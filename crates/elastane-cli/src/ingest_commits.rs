use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use regex::RegexSet;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use elastane_core::LayerId;
use elastane_core::auth::resolve_local_layer_actor;
use elastane_engine::{DatabaseManager, EnsuredLayer};
use elastane_protocol::{
    CatchUpQuery, IngestTipDto, IngestionRunMeta, MemoryAddBatchRequest, MemoryAddBatchResponse, MemoryAddRequest,
    TipAdd, UpsertOutcome,
};
use elastane_timeline::Timeline;

use crate::ingest_route::{self, RemoteRoute, RouteFlags, RunKind, TargetReport};
use crate::instance;
use crate::transport::{self, ResolvedInstance, Transport, destroy_session, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Field / record separators — must match the Python implementation.
// ---------------------------------------------------------------------------

const FIELD_SEP: char = '\x00';
const RECORD_SEP: char = '\x01';

// ---------------------------------------------------------------------------
// Skip patterns and ignore globs — match Python defaults exactly.
// ---------------------------------------------------------------------------

const SKIP_PATTERNS: &[&str] = &[r"(?i)^fix typo", r"(?i)^wip\b", r"(?i)^formatting\b", r"(?i)^lint\b"];

const IGNORE_GLOBS: &[&str] = &["*.lock", ".gitignore"];

// ---------------------------------------------------------------------------
// Repository identity caps
// ---------------------------------------------------------------------------

/// Maximum byte length accepted for `--repo-name`.
pub(crate) const REPO_NAME_BYTE_CAP: usize = 256;

/// Maximum byte length accepted for an auto-derived normalized origin.
const NORMALIZED_ORIGIN_BYTE_CAP: usize = 512;

/// Static prefix shared by every commit canonical ID.
const COMMIT_CANONICAL_ID_PREFIX: &str = "ingest:commit:";

/// Maximum byte length of an assembled commit canonical ID.
const COMMIT_CANONICAL_ID_BYTE_CAP: usize = 2048;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Mode of ingestion.
#[derive(Debug, Clone, Copy)]
pub(crate) enum IngestMode {
    Bulk,
    CatchUp,
}

// ---------------------------------------------------------------------------
// Internal types
// ---------------------------------------------------------------------------

/// A parsed git commit.
#[derive(Debug, Clone)]
struct Commit {
    sha: String,
    author: String,
    date: String,
    subject: String,
    body: String,
    parents: Vec<String>,
    diffstat: String,
}

/// Persisted catch-up state.
#[derive(Debug, Serialize, Deserialize)]
struct CommitState {
    last_commit_sha: String,
}

// ---------------------------------------------------------------------------
// Git interaction
// ---------------------------------------------------------------------------

/// Run a git command in the given repo and return stdout.
fn run_git(repo_path: &Path, args: &[&str]) -> CliResult<String> {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(repo_path)
        .output()
        .map_err(|e| CliError::GitCommand {
            reason: format!("failed to run git: {e}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CliError::GitCommand {
            reason: format!(
                "git {} failed (exit {}): {}",
                args.join(" "),
                output.status.code().unwrap_or(-1),
                stderr.trim()
            ),
        });
    }

    String::from_utf8(output.stdout).map_err(|e| CliError::GitCommand {
        reason: format!("non-UTF-8 git output: {e}"),
    })
}

/// Whether `sha` is a full lowercase object name. Anything else is not sent to git as an object name, since git would
/// read `HEAD` or a branch name as one.
fn is_full_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64) && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The members of `shas` that are commit objects in the clone, from one `git cat-file --batch-check` call.
///
/// A blob or a tree is not a commit, and a SHA the clone lacks is not present. Both are left out. A name that is not a
/// full SHA is left out without asking git.
fn commits_present(repo_path: &Path, shas: &[String]) -> CliResult<HashSet<String>> {
    let wanted: Vec<&String> = shas.iter().filter(|sha| is_full_sha(sha)).collect();
    if wanted.is_empty() {
        return Ok(HashSet::new());
    }
    let git_error = |reason: String| CliError::GitCommand { reason };
    let mut child = std::process::Command::new("git")
        .args(["cat-file", "--batch-check"])
        .current_dir(repo_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| git_error(format!("failed to run git: {e}")))?;
    let mut stdin = child.stdin.take().expect("stdin was piped");
    let input: String = wanted.iter().map(|sha| format!("{sha}\n")).collect();
    // A writer thread keeps a long list from filling git's output pipe while this side still writes.
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        stdin.write_all(input.as_bytes())
    });
    let output = child
        .wait_with_output()
        .map_err(|e| git_error(format!("git cat-file --batch-check failed: {e}")))?;
    writer
        .join()
        .map_err(|_| git_error("git cat-file input thread panicked".to_string()))?
        .map_err(|e| git_error(format!("failed to write to git cat-file: {e}")))?;
    if !output.status.success() {
        return Err(git_error(format!(
            "git cat-file --batch-check failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (name, kind) = (fields.next()?, fields.next()?);
            (kind == "commit").then(|| name.to_string())
        })
        .collect())
}

/// The commits listed in the clone's shallow file, which are the boundary where its history is cut.
fn shallow_boundary(repo_path: &Path) -> CliResult<HashSet<String>> {
    let path = run_git(repo_path, &["rev-parse", "--git-path", "shallow"])?;
    let path = PathBuf::from(path.trim());
    let path = if path.is_absolute() { path } else { repo_path.join(path) };
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(CliError::GitCommand {
            reason: format!("failed to read `{}`: {e}", path.display()),
        }),
    }
}

/// Fails when a walk includes a commit at the clone's shallow boundary.
///
/// Such a walk stops where the clone's history stops. The commits before it were never read, so catching up from it
/// would leave a hole and still record the tip. Fetching the full history fixes it.
fn check_shallow_boundary(repo_path: &Path, commits: &[Commit]) -> CliResult<()> {
    let boundary = shallow_boundary(repo_path)?;
    if boundary.is_empty() {
        return Ok(());
    }
    match commits.iter().find(|commit| boundary.contains(&commit.sha)) {
        None => Ok(()),
        Some(commit) => Err(CliError::IngestCommits {
            reason: format!(
                "the walk reached the shallow-clone boundary at {}, so the commits before it are missing. Fetch the \
                 full history and run again: set `fetch-depth: 0` on the CI checkout, or run `git fetch --unshallow`",
                &commit.sha[..7]
            ),
        }),
    }
}

/// Fetch diffstat for a single commit.
fn get_diffstat(repo_path: &Path, commit: &Commit) -> CliResult<String> {
    if commit.parents.is_empty() {
        // Root commit: use diff-tree --root to avoid requiring the empty tree object.
        run_git(repo_path, &["diff-tree", "--stat", "--root", &commit.sha])
    } else {
        let range = format!("{}^..{}", commit.sha, commit.sha);
        run_git(repo_path, &["diff", "--stat", &range])
    }
}

/// Parse git log output into Commit structs, fetching diffstat for each.
///
/// `revision_args` is what follows `git log`'s own flags: a range such as `abc..HEAD`, or `HEAD ^abc`, or
/// `--no-walk` and the commits to show. Empty means everything reachable from `HEAD`.
fn read_commits(repo_path: &Path, revision_args: &[String]) -> CliResult<Vec<Commit>> {
    // Use git's %x00 / %x01 hex escapes to embed NUL and SOH bytes in the
    // format string, since std::process::Command rejects literal NUL in args.
    let format_flag = format!(
        "--format={}",
        ["%H", "%an", "%aI", "%P", "%s", "%b"].join("%x00") + "%x01"
    );
    let mut log_args = vec!["log", "--reverse", format_flag.as_str()];
    log_args.extend(revision_args.iter().map(String::as_str));

    let raw = run_git(repo_path, &log_args)?;
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }

    let mut commits = Vec::new();
    for record in raw.split(RECORD_SEP) {
        let record = record.trim();
        if record.is_empty() {
            continue;
        }

        let fields: Vec<&str> = record.splitn(6, FIELD_SEP).collect();
        if fields.len() < 6 {
            warn!(
                fields_found = fields.len(),
                fields_expected = 6,
                record_len = record.len(),
                "skipping malformed commit record",
            );
            continue;
        }

        let parents_str = fields[3].trim();
        let parents: Vec<String> = if parents_str.is_empty() {
            Vec::new()
        } else {
            parents_str.split(' ').map(String::from).collect()
        };

        let mut commit = Commit {
            sha: fields[0].to_string(),
            author: fields[1].to_string(),
            date: fields[2].to_string(),
            subject: fields[4].to_string(),
            body: fields[5].trim().to_string(),
            parents,
            diffstat: String::new(),
        };

        commit.diffstat = get_diffstat(repo_path, &commit)?;
        commits.push(commit);
    }

    Ok(commits)
}

// ---------------------------------------------------------------------------
// Filtering
// ---------------------------------------------------------------------------

/// Extract file paths from git diff --stat output.
fn parse_diffstat_files(diffstat: &str) -> Vec<String> {
    diffstat
        .lines()
        .filter_map(|line| {
            let (path_part, _) = line.split_once('|')?;
            let path = path_part.trim();
            if path.is_empty() { None } else { Some(path.to_string()) }
        })
        .collect()
}

/// Check whether a filename matches any of the ignore globs.
fn matches_ignore_glob(filename: &str, path: &str) -> bool {
    for glob_pat in IGNORE_GLOBS {
        if glob::Pattern::new(glob_pat)
            .map(|p| p.matches(filename) || p.matches(path))
            .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// Check whether a commit is trivial and should be skipped.
fn is_trivial(commit: &Commit, skip_set: &RegexSet) -> bool {
    // Merge commit.
    if commit.parents.len() > 1 {
        return true;
    }

    // Subject matches a skip pattern.
    if skip_set.is_match(&commit.subject) {
        return true;
    }

    // All changed files match ignore globs.
    let changed_files = parse_diffstat_files(&commit.diffstat);
    if !changed_files.is_empty() {
        let all_ignored = changed_files.iter().all(|f| {
            let basename = Path::new(f).file_name().unwrap_or_default().to_string_lossy();
            matches_ignore_glob(&basename, f)
        });
        if all_ignored {
            return true;
        }
    }

    false
}

/// Filter out trivial commits. Returns (kept, skipped_count).
fn filter_commits(commits: Vec<Commit>, no_filter: bool) -> (Vec<Commit>, usize) {
    if no_filter {
        return (commits, 0);
    }

    let skip_set = RegexSet::new(SKIP_PATTERNS).expect("hard-coded patterns are valid");
    let total = commits.len();
    let kept: Vec<Commit> = commits.into_iter().filter(|c| !is_trivial(c, &skip_set)).collect();
    let skipped = total - kept.len();
    (kept, skipped)
}

// ---------------------------------------------------------------------------
// Enriched text formatting
// ---------------------------------------------------------------------------

/// Format a commit as enriched text for memory ingestion.
fn format_enriched_text(commit: &Commit, repo_name: &str) -> String {
    let mut lines = vec![
        format!("[Commit: {}]", &commit.sha[..7]),
        format!("[Author: {}]", commit.author),
        format!("[Date: {}]", commit.date),
        format!("[Repository: {repo_name}]"),
        String::new(),
        format!("Subject: {}", commit.subject),
    ];

    if !commit.body.is_empty() {
        lines.push(String::new());
        lines.push("Body:".to_string());
        lines.push(commit.body.clone());
    }

    let diffstat_trimmed = commit.diffstat.trim();
    if !diffstat_trimmed.is_empty() {
        lines.push(String::new());
        lines.push("Files changed:".to_string());
        lines.push(diffstat_trimmed.to_string());
    }

    lines.join("\n") + "\n"
}

// ---------------------------------------------------------------------------
// Commit state management
// ---------------------------------------------------------------------------

/// Path to the commit state file for a repo within a database dir
/// (local-mode layout — preserved for backwards compatibility with existing
/// installations).
fn commit_state_path(db_dir: &Path, repo_name: &str) -> PathBuf {
    db_dir.join(format!(".commit-state-{repo_name}.json"))
}

/// Filename for the per-repo commit state file in remote mode.
///
/// Sits inside the per-instance cache directory, so the basename is sufficient
/// for isolation. Naming differs from local mode (`.commit-state-{repo}.json`)
/// because the cache layout uses unhidden, prefix-tagged filenames sharing a
/// directory with their `instance.json` sidecar.
fn remote_commit_state_filename(repo_name: &str) -> String {
    format!("commit-{repo_name}.json")
}

/// Load the last ingested SHA from disk.
fn load_commit_state(path: &Path) -> Option<String> {
    let data = std::fs::read_to_string(path).ok()?;
    let state: CommitState = serde_json::from_str(&data).ok()?;
    Some(state.last_commit_sha)
}

/// Atomically save the last ingested SHA to disk.
fn save_commit_state(path: &Path, sha: &str) -> CliResult<()> {
    let state = CommitState {
        last_commit_sha: sha.to_string(),
    };
    let json = serde_json::to_string(&state).map_err(|e| CliError::IngestCommits {
        reason: format!("failed to serialize commit state: {e}"),
    })?;

    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &json).map_err(|e| CliError::IngestCommits {
        reason: format!("failed to write commit state: {e}"),
    })?;
    std::fs::rename(&tmp, path).map_err(|e| CliError::IngestCommits {
        reason: format!("failed to rename commit state: {e}"),
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Database resolution
// ---------------------------------------------------------------------------

/// Derive a repository name from the repo path.
fn repo_name(repo_path: &Path) -> String {
    repo_path.file_name().unwrap_or_default().to_string_lossy().to_string()
}

/// Required `git rev-parse HEAD` for the source repository. Unlike the
/// document path's best-effort variant, ingest-commits cannot run outside a
/// git repo, so any failure here is loud.
fn resolve_head_sha(repo_path: &Path) -> CliResult<String> {
    let stdout = run_git(repo_path, &["rev-parse", "HEAD"])?;
    let sha = stdout.trim().to_string();
    if sha.is_empty() {
        return Err(CliError::IngestCommits {
            reason: "git rev-parse HEAD returned empty output (no HEAD ref?)".to_string(),
        });
    }
    Ok(sha)
}

/// Items per HTTP sub-batch when posting to `/memory/add-batch` in remote
/// mode. Bounds wire payload size and gives the server a chance to release
/// embedding-pass memory between batches.
pub(crate) const REMOTE_BATCH_SIZE: usize = 100;

/// Resolve (and create on first write) the writable layer for a local commit
/// ingest through the shared get-or-create seam.
///
/// Mirrors the document path: an identity-tier layer (the least-authoritative
/// tier) selected by `<identity_tier> = "<actor>"`, where the actor is
/// `ELASTANE_USER` → `$USER`, falling back to `"local"`. The first write creates
/// this layer (and locks the tier hierarchy); a later write resolves the same
/// layer.
fn ensure_target_layer(manager: &mut DatabaseManager) -> CliResult<EnsuredLayer> {
    let identity_tier = manager
        .hierarchy()
        .ok_or_else(|| CliError::IngestCommits {
            reason: "no hierarchy loaded".to_string(),
        })?
        .tiers()
        .last()
        .ok_or_else(|| CliError::IngestCommits {
            reason: "hierarchy has no tiers".to_string(),
        })?
        .clone();

    let actor = resolve_local_layer_actor().map_err(|e| CliError::IngestCommits {
        reason: format!("invalid actor identity for layer: {e}"),
    })?;
    let layer_id = LayerId::new(&actor).map_err(|e| CliError::IngestCommits {
        reason: format!("invalid actor identity for layer: {e}"),
    })?;
    let mut selectors = BTreeMap::new();
    selectors.insert(identity_tier.as_str().to_string(), actor.clone());

    manager
        .ensure_writable_layer(&layer_id, &actor, &identity_tier, None, &selectors, true)
        .map_err(|e| CliError::IngestCommits {
            reason: format!("failed to resolve writable layer: {e}"),
        })
}

// ---------------------------------------------------------------------------
// Repository identity (origin extraction + --repo-name override)
// ---------------------------------------------------------------------------

/// Clap value parser for `--repo-name`. Enforces the 256-byte cap and rejects empty values.
pub(crate) fn parse_repo_name(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Err("--repo-name must not be empty".to_string());
    }
    if s.len() > REPO_NAME_BYTE_CAP {
        return Err(format!(
            "--repo-name is {} bytes, exceeds {}-byte cap",
            s.len(),
            REPO_NAME_BYTE_CAP
        ));
    }
    Ok(s.to_string())
}

/// Normalize a git origin URL to `host/owner/repo` form.
///
/// Accepts ssh (scp-style and `ssh://`), git, http(s) URLs. Strips userinfo, port,
/// query, fragment, trailing slash, and a `.git` suffix on the final path segment.
/// Lowercases the host; preserves the case of owner/repo segments. Rejects local
/// filesystem paths (including `file://`) — operators must use `--repo-name` instead.
fn normalize_origin_url(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty origin URL".to_string());
    }

    let (host, raw_path) = if let Some(scheme_end) = s.find("://") {
        let scheme = s[..scheme_end].to_ascii_lowercase();
        match scheme.as_str() {
            "ssh" | "git" | "https" | "http" => {}
            "file" => {
                return Err(format!(
                    "origin appears to be a local filesystem path (`{raw}`); local paths do not provide stable cross-machine identity. Pass --repo-name <value> to set an explicit identity"
                ));
            }
            other => return Err(format!("unsupported origin URL scheme `{other}`")),
        }
        let rest = &s[scheme_end + 3..];
        let (authority, path) = match rest.find('/') {
            Some(slash) => (&rest[..slash], &rest[slash + 1..]),
            None => (rest, ""),
        };
        let authority = match authority.rsplit_once('@') {
            Some((_, host_part)) => host_part,
            None => authority,
        };
        let host = match authority.rsplit_once(':') {
            Some((host_part, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host_part,
            _ => authority,
        };
        if host.is_empty() {
            return Err("origin URL missing host".to_string());
        }
        (host.to_string(), path.to_string())
    } else if is_scp_form(s) {
        let colon_pos = s.find(':').expect("scp form has a colon");
        let authority = &s[..colon_pos];
        let path = &s[colon_pos + 1..];
        let host = match authority.rsplit_once('@') {
            Some((_, h)) => h,
            None => authority,
        };
        if host.is_empty() {
            return Err("origin URL missing host".to_string());
        }
        (host.to_string(), path.to_string())
    } else {
        return Err(format!(
            "origin appears to be a local filesystem path (`{raw}`); local paths do not provide stable cross-machine identity. Pass --repo-name <value> to set an explicit identity"
        ));
    };

    let path_no_qf = raw_path.split(['?', '#']).next().unwrap_or("");
    let path_trimmed = path_no_qf.trim_end_matches('/').trim_start_matches('/');
    if path_trimmed.is_empty() {
        return Err("origin URL has no path component".to_string());
    }

    let mut segments: Vec<&str> = path_trimmed.split('/').filter(|seg| !seg.is_empty()).collect();
    if segments.is_empty() {
        return Err("origin URL has no path component".to_string());
    }

    let last = segments.pop().expect("segments non-empty");
    let last = last.strip_suffix(".git").unwrap_or(last);
    if last.is_empty() {
        return Err("origin URL has empty repo segment".to_string());
    }
    segments.push(last);

    if segments.len() < 2 {
        return Err(format!(
            "origin URL path must have at least owner/repo, got `{}`",
            segments.join("/")
        ));
    }

    let host_lower = host.to_ascii_lowercase();
    Ok(format!("{host_lower}/{}", segments.join("/")))
}

/// Detect scp-style URLs (`user@host:path`). The pattern is: an `@`, then a host
/// segment with no `/`, then a `:`, then a non-empty path.
fn is_scp_form(s: &str) -> bool {
    if s.contains("://") {
        return false;
    }
    let Some(at_pos) = s.find('@') else {
        return false;
    };
    let after_at = &s[at_pos + 1..];
    let Some(colon_offset) = after_at.find(':') else {
        return false;
    };
    if after_at[..colon_offset].contains('/') {
        return false;
    }
    !after_at[colon_offset + 1..].is_empty()
}

/// Read and normalize the `origin` remote URL for the given repo.
///
/// Returns `Ok(None)` when no `origin` remote is configured (recoverable via
/// `--repo-name`). Returns `Err` for any other git failure, for an unparseable
/// origin URL, or when the normalized form exceeds the 512-byte cap.
fn extract_normalized_origin(repo_path: &Path) -> CliResult<Option<String>> {
    let output = std::process::Command::new("git")
        .args(["remote", "get-url", "origin"])
        .current_dir(repo_path)
        .output()
        .map_err(|e| CliError::GitCommand {
            reason: format!("failed to run git: {e}"),
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.to_lowercase().contains("no such remote") {
            return Ok(None);
        }
        return Err(CliError::GitCommand {
            reason: format!(
                "git remote get-url origin failed (exit {}): {}",
                output.status.code().unwrap_or(-1),
                stderr.trim()
            ),
        });
    }

    let raw_stdout = String::from_utf8(output.stdout).map_err(|e| CliError::GitCommand {
        reason: format!("non-UTF-8 git output: {e}"),
    })?;
    let raw = raw_stdout.trim();

    let normalized = normalize_origin_url(raw).map_err(|reason| CliError::IngestCommits {
        reason: format!("failed to normalize origin URL `{raw}`: {reason}. Pass --repo-name <value> to override"),
    })?;

    if normalized.len() > NORMALIZED_ORIGIN_BYTE_CAP {
        return Err(CliError::IngestCommits {
            reason: format!(
                "normalized origin `{normalized}` is {} bytes, exceeds {}-byte cap. \
This indicates an unusual origin URL — investigate `git remote get-url origin` rather than working around it. \
If the value is intentional, pass --repo-name <value> (max {} bytes) to override",
                normalized.len(),
                NORMALIZED_ORIGIN_BYTE_CAP,
                REPO_NAME_BYTE_CAP
            ),
        });
    }

    Ok(Some(normalized))
}

/// Resolve the repository identity used for deterministic canonical IDs.
///
/// Precedence: explicit `--repo-name` overrides origin. When neither is
/// available, fail loudly with both remediations in the error message.
fn resolve_repo_identity(repo_path: &Path, repo_name_override: Option<&str>) -> CliResult<String> {
    if let Some(name) = repo_name_override {
        return Ok(name.to_string());
    }
    match extract_normalized_origin(repo_path)? {
        Some(identity) => Ok(identity),
        None => Err(CliError::IngestCommits {
            reason: "no `origin` remote configured and no --repo-name provided. Either:\n  \
                     (1) assign an origin remote: `git remote add origin <url>`\n  \
                     (2) pass an explicit identity: `--repo-name <value>` (max 256 bytes)"
                .to_string(),
        }),
    }
}

/// Construct `ingest:commit:{repo_identity}:{commit_sha}` and validate the
/// total byte length against the 2048-byte cap. On over-cap, the error names
/// the component(s) responsible together with their byte counts so an operator
/// can see which input pushed the construction past the limit.
fn build_commit_canonical_id(repo_identity: &str, commit_sha: &str) -> CliResult<String> {
    let id = format!("{COMMIT_CANONICAL_ID_PREFIX}{repo_identity}:{commit_sha}");
    if id.len() <= COMMIT_CANONICAL_ID_BYTE_CAP {
        return Ok(id);
    }

    // Fixed overhead: prefix + the `:` separator between repo_identity and sha.
    let fixed = COMMIT_CANONICAL_ID_PREFIX.len() + 1;
    let budget = COMMIT_CANONICAL_ID_BYTE_CAP.saturating_sub(fixed);
    let mut offenders: Vec<String> = Vec::new();
    if repo_identity.len() > REPO_NAME_BYTE_CAP {
        offenders.push(format!("repo_identity is {} bytes", repo_identity.len()));
    }
    if commit_sha.len() > 64 {
        offenders.push(format!("commit_sha is {} bytes", commit_sha.len()));
    }
    if offenders.is_empty() {
        offenders.push(format!(
            "combined repo_identity ({} bytes) + commit_sha ({} bytes) exceed budget of {} bytes",
            repo_identity.len(),
            commit_sha.len(),
            budget
        ));
    }
    Err(CliError::IngestCommits {
        reason: format!(
            "canonical ID is {} bytes, exceeds {}-byte cap: {}",
            id.len(),
            COMMIT_CANONICAL_ID_BYTE_CAP,
            offenders.join("; ")
        ),
    })
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

/// Entry point: run the ingest-commits pipeline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run(
    repo_path: &Path,
    mode: IngestMode,
    no_filter: bool,
    dry_run: bool,
    repo_name_override: Option<&str>,
    instance_override: Option<&str>,
    route_flags: &RouteFlags,
    argv_subset: Vec<String>,
    json: bool,
) -> CliResult<()> {
    let repo_path = repo_path.canonicalize().map_err(|e| CliError::IngestCommits {
        reason: format!("invalid repo path `{}`: {e}", repo_path.display()),
    })?;
    let repo_identity = resolve_repo_identity(&repo_path, repo_name_override)?;
    let repo_name = repo_name(&repo_path);

    // Detect the branch and find the one `.elastane.toml` that supplies the selectors, instance, and default branch.
    let setup = ingest_route::plan_run(RunKind::Commits, &repo_path, route_flags)?;

    // Resolve the target instance (--instance flag > ELASTANE_INSTANCE >
    // .elastane.toml > local://default).
    let instance_str = match instance_override {
        Some(inst) => inst.to_string(),
        None => transport::resolve_instance(Some(&setup.instance_config))?,
    };
    let target = transport::resolve_instance_target(&instance_str)?;

    // Mint a single run UUID per invocation; the same UUID rides on every
    // sub-batch so the server's idempotent IngestionRun creation kicks in.
    let run_uuid = uuid::Uuid::new_v4().to_string();
    let source_repo_revision = resolve_head_sha(&repo_path)?;
    let ingestion_run = IngestionRunMeta {
        run_uuid,
        source_repo_revision: Some(source_repo_revision),
        argv: argv_subset,
    };

    // Resolve the catch-up state file path once, target-agnostic. Local mode
    // keeps state in the per-database directory; remote mode keeps it in
    // `$XDG_CACHE_HOME/elastane/state/{instance-key}/` so two instances stay
    // isolated.
    let state_path: PathBuf = match &target {
        ResolvedInstance::Local { db_dir } => commit_state_path(db_dir, &repo_name),
        ResolvedInstance::Remote { base_url } => instance::ensure_remote_state_dir(base_url)
            .map_err(|e| CliError::IngestCommits {
                reason: format!("failed to prepare remote state cache: {e}"),
            })?
            .join(remote_commit_state_filename(&repo_name)),
    };

    // The target layer's registration holds the tips this repo has ingested into it.
    let catch_up_query = CatchUpQuery {
        repo: Some(repo_identity.clone()),
        doc_keys: Vec::new(),
    };

    match target {
        ResolvedInstance::Local { db_dir } => {
            let route = ingest_route::resolve_local(RunKind::Commits, &db_dir, &setup, Some(&catch_up_query))?;
            let target = route.as_ref().map(|route| &route.target);
            ingest_route::announce_target(target, json);

            // A resolved local route keeps its tips in the local registry. Only a run that resolved no route, which
            // cannot write, would fall back to the client file.
            let source = match &route {
                Some(route) => CatchUpSource::Held(&route.catch_up.tips),
                None => CatchUpSource::ClientFile(&state_path),
            };
            let selection = SelectionInputs {
                repo_path: &repo_path,
                mode,
                no_filter,
                source,
            };
            let Some(selected) = select_commits(&selection)? else {
                return report_no_commits(target, json);
            };
            if dry_run {
                return report_dry_run(&selected, target, json);
            }
            run_local(
                &db_dir,
                &repo_name,
                &repo_identity,
                &selected,
                ingestion_run.source_repo_revision.as_deref().unwrap_or_default(),
                &state_path,
                route.is_some(),
                route.as_ref().and_then(|route| route.routed_layer.as_ref()),
                target,
                json,
            )
        }
        ResolvedInstance::Remote { base_url } => {
            let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::IngestCommits {
                reason: format!("failed to create tokio runtime: {e}"),
            })?;
            let (transport, session_id) = runtime.block_on(ingest_route::connect(&setup, &instance_str))?;

            let outcome = (|| {
                let route = runtime.block_on(ingest_route::resolve_remote(
                    RunKind::Commits,
                    &transport,
                    session_id.as_deref(),
                    &setup,
                    Some(&catch_up_query),
                ))?;
                ingest_route::announce_target(route.target.as_ref(), json);

                // A server that resolved the route holds the tips. One that predates routing holds none, so the run
                // keeps its client file and never touches the server's records.
                let held = route
                    .catch_up
                    .as_ref()
                    .map(|state| state.tips.as_slice())
                    .unwrap_or(&[]);
                let source = if route.server_holds_state() {
                    CatchUpSource::Held(held)
                } else {
                    CatchUpSource::ClientFile(&state_path)
                };
                let selection = SelectionInputs {
                    repo_path: &repo_path,
                    mode,
                    no_filter,
                    source,
                };
                let Some(selected) = select_commits(&selection)? else {
                    return report_no_commits(route.target.as_ref(), json);
                };
                if dry_run {
                    return report_dry_run(&selected, route.target.as_ref(), json);
                }
                runtime.block_on(run_remote(
                    &transport,
                    session_id.as_deref(),
                    &base_url,
                    &repo_name,
                    &repo_identity,
                    &selected,
                    &ingestion_run,
                    &route,
                    &state_path,
                    json,
                ))
            })();

            if let Some(sid) = session_id.as_deref() {
                runtime.block_on(destroy_session(&transport, sid));
            }
            outcome
        }
    }
}

/// Known-missing commits named on one `git log --no-walk` command line. At 41 bytes each this stays far below the
/// operating system's argument limit.
const RESEND_PIECE: usize = 500;

/// Where a catch-up run finds what it already ingested.
enum CatchUpSource<'a> {
    /// The run's client state file. A server that predates routing holds no state, so such a run keeps the file.
    ClientFile(&'a Path),
    /// The tips that the target layer's registration holds for this repo.
    Held(&'a [IngestTipDto]),
}

/// What a run needs to choose its commits.
struct SelectionInputs<'a> {
    repo_path: &'a Path,
    mode: IngestMode,
    no_filter: bool,
    source: CatchUpSource<'a>,
}

/// The commits a run ingests.
struct SelectedCommits {
    filtered: Vec<Commit>,
    skipped: usize,
    /// The newest commit in the revision range. The client file records it.
    latest_sha: String,
    /// Known-missing commits the walk read again. Each is sent unless the filter drops it.
    resent: HashSet<String>,
}

/// The revision arguments that walk everything a clone holds and the target does not, and the commits to send again.
struct Walk {
    /// Arguments for `git log`. Empty walks everything reachable from `HEAD`.
    revision_args: Vec<String>,
    /// Known-missing commits the clone has.
    resend: Vec<String>,
}

/// Plans the walk as `HEAD --not <tips the clone has>`, plus the known-missing commits the clone has.
///
/// Presence means a commit object, checked for every tip and every known-missing commit in one git call. A tip the
/// clone lacks, such as a developer's unpushed commit, is left out. That only makes the walk larger.
fn plan_walk(repo_path: &Path, tips: &[IngestTipDto]) -> CliResult<Walk> {
    let mut names: Vec<String> = Vec::new();
    for tip in tips {
        names.push(tip.sha.clone());
        names.extend(tip.known_missing.iter().cloned());
    }
    names.sort();
    names.dedup();
    let present = commits_present(repo_path, &names)?;

    let mut revision_args = Vec::new();
    let present_tips: Vec<&str> = tips
        .iter()
        .map(|tip| tip.sha.as_str())
        .filter(|sha| present.contains(*sha))
        .collect();
    if !present_tips.is_empty() {
        revision_args.push("HEAD".to_string());
        revision_args.extend(present_tips.iter().map(|sha| format!("^{sha}")));
    }
    let mut resend: Vec<String> = tips
        .iter()
        .flat_map(|tip| tip.known_missing.iter().cloned())
        .filter(|sha| present.contains(sha))
        .collect();
    resend.sort();
    resend.dedup();
    Ok(Walk { revision_args, resend })
}

/// Chooses the revision range, reads the commits in it, and filters out the trivial ones.
///
/// A bulk run walks everything. A catch-up run walks what the target lacks: from held tips, the commits not reachable
/// from any tip the clone has, and the known-missing commits again. From a client file, the range after its SHA.
/// A walk that includes a commit at the clone's shallow boundary fails.
///
/// `None` means there is nothing to walk.
fn select_commits(inputs: &SelectionInputs<'_>) -> CliResult<Option<SelectedCommits>> {
    let (revision_args, resend) = match (inputs.mode, &inputs.source) {
        (IngestMode::Bulk, _) => (Vec::new(), Vec::new()),
        (IngestMode::CatchUp, CatchUpSource::Held(tips)) => {
            let walk = plan_walk(inputs.repo_path, tips)?;
            (walk.revision_args, walk.resend)
        }
        (IngestMode::CatchUp, CatchUpSource::ClientFile(state_path)) => match load_commit_state(state_path) {
            Some(sha) if commits_present(inputs.repo_path, std::slice::from_ref(&sha))?.contains(&sha) => {
                (vec![format!("{sha}..HEAD")], Vec::new())
            }
            Some(sha) => {
                warn!(
                    sha_short = &sha[..sha.len().min(7)],
                    "stored SHA not found (rebase?); falling back to bulk",
                );
                (Vec::new(), Vec::new())
            }
            None => (Vec::new(), Vec::new()),
        },
    };

    let in_range = read_commits(inputs.repo_path, &revision_args)?;
    let latest_sha = in_range.last().map(|commit| commit.sha.clone());
    // A long list goes to git in pieces, so the command line stays under the OS argument limit.
    let mut all_commits = Vec::new();
    for piece in resend.chunks(RESEND_PIECE) {
        let mut args = vec!["--no-walk".to_string()];
        args.extend(piece.iter().cloned());
        all_commits.extend(read_commits(inputs.repo_path, &args)?);
    }
    // The known-missing commits are older, so they go first. One that the range holds too is sent once.
    let resent: HashSet<String> = all_commits.iter().map(|commit| commit.sha.clone()).collect();
    all_commits.extend(in_range.into_iter().filter(|commit| !resent.contains(&commit.sha)));

    check_shallow_boundary(inputs.repo_path, &all_commits)?;

    let Some(latest_sha) = latest_sha.or_else(|| all_commits.last().map(|commit| commit.sha.clone())) else {
        return Ok(None);
    };
    let (filtered, skipped) = filter_commits(all_commits, inputs.no_filter);
    Ok(Some(SelectedCommits {
        filtered,
        skipped,
        latest_sha,
        resent,
    }))
}

/// The known-missing commits a run read again that are no longer missing.
///
/// A commit leaves the lists when it was read and not rejected again. That includes one the trivial-commit filter
/// dropped, which the run will never send, so it must not stay known-missing forever. The client names them, and the
/// server only removes what it is told.
fn resolved_shas(resent: &HashSet<String>, rejected: &[String]) -> Vec<String> {
    let mut resolved: Vec<String> = resent.iter().filter(|sha| !rejected.contains(sha)).cloned().collect();
    resolved.sort();
    resolved
}

/// Splits a tip's lists into adds that each fit the server's per-add cap.
///
/// Every add names the same tip, and the server unions them, so the pieces together equal one add. There is always
/// at least one add, since the tip itself must be recorded.
fn split_tip_lists(rejected: &[String], resolved: &[String]) -> Vec<(Vec<String>, Vec<String>)> {
    let cap = elastane_core::MAX_KNOWN_MISSING;
    let pieces = rejected.len().div_ceil(cap).max(resolved.len().div_ceil(cap)).max(1);
    (0..pieces)
        .map(|n| {
            let piece = |list: &[String]| list.iter().skip(n * cap).take(cap).cloned().collect::<Vec<String>>();
            (piece(rejected), piece(resolved))
        })
        .collect()
}

/// Records a finished local run in the registry, unless the run had write errors.
///
/// A commit that failed to write sits behind the tip otherwise, and no later run would send it. Without a record the
/// next run walks the same commits again. Returns whether a tip was recorded.
fn record_local_run(
    registry: &elastane_core::LayerRegistry,
    layer_id: &LayerId,
    repo_identity: &str,
    head_sha: &str,
    resolved: &[String],
    errors: &[String],
) -> CliResult<bool> {
    if !errors.is_empty() {
        return Ok(false);
    }
    for (rejected_shas, resolved_shas) in split_tip_lists(&[], resolved) {
        registry
            .add_ingest_tip(layer_id, repo_identity, head_sha, &rejected_shas, &resolved_shas)
            .map_err(|e| CliError::IngestCommits {
                reason: format!("failed to record the ingested tip: {e}"),
            })?;
    }
    Ok(true)
}

fn report_no_commits(target: Option<&TargetReport>, json: bool) -> CliResult<()> {
    if json {
        emit_run_json_local(0, 0, 0, &[], target)?;
    } else {
        println!("No commits to ingest.");
    }
    Ok(())
}

fn report_dry_run(selected: &SelectedCommits, target: Option<&TargetReport>, json: bool) -> CliResult<()> {
    let total = selected.filtered.len();
    let skipped = selected.skipped;
    if json {
        emit_run_json_local(total, 0, skipped, &[], target)?;
    } else {
        for (idx, commit) in selected.filtered.iter().enumerate() {
            println!("[{}/{}] {} {}", idx + 1, total, &commit.sha[..7], commit.subject);
        }
        println!("\nDry run: {total} commits would be ingested, {skipped} skipped");
    }
    Ok(())
}

#[derive(Serialize)]
struct IngestCommitsOutput<'a> {
    processed: usize,
    already_ingested: usize,
    skipped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a TargetReport>,
    errors: &'a [String],
}

#[derive(Serialize)]
struct IngestCommitsRemoteOutput<'a> {
    processed: usize,
    already_ingested: usize,
    skipped: usize,
    sub_batches_sent: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<&'a TargetReport>,
    errors: &'a [String],
    /// Commits a secret scan rejected. They are sent again on every run.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    rejected: &'a [String],
}

fn emit_run_json_local(
    processed: usize,
    already_ingested: usize,
    skipped: usize,
    errors: &[String],
    target: Option<&TargetReport>,
) -> CliResult<()> {
    let output = IngestCommitsOutput {
        processed,
        already_ingested,
        skipped,
        target,
        errors,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| CliError::IngestCommits {
            reason: format!("failed to serialize ingest report as JSON: {e}"),
        })?,
    );
    Ok(())
}

fn emit_run_json_remote(
    processed: usize,
    already_ingested: usize,
    skipped: usize,
    sub_batches_sent: usize,
    errors: &[String],
    rejected: &[String],
    target: Option<&TargetReport>,
) -> CliResult<()> {
    let output = IngestCommitsRemoteOutput {
        processed,
        already_ingested,
        skipped,
        sub_batches_sent,
        target,
        errors,
        rejected,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|e| CliError::IngestCommits {
            reason: format!("failed to serialize ingest report as JSON: {e}"),
        })?,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Local (direct-DB) ingestion path
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn run_local(
    db_dir: &Path,
    repo_name: &str,
    repo_identity: &str,
    selected: &SelectedCommits,
    head_sha: &str,
    state_path: &Path,
    registry_state: bool,
    routed_layer: Option<&LayerId>,
    target: Option<&TargetReport>,
    json: bool,
) -> CliResult<()> {
    let filtered = selected.filtered.as_slice();
    let latest_sha = selected.latest_sha.as_str();
    let skipped = selected.skipped;
    if !json {
        println!(
            "Note: local-mode ingestion does not generate embeddings. \
             Use --instance http(s)://... or run a separate embedding pass for these memories to be searchable."
        );
    }

    let mut manager = transport::open_existing(db_dir)?;
    // A routed shared layer already exists and is never created here. Only the principal's own layer is
    // get-or-create.
    let layer_id = match routed_layer {
        Some(layer_id) => layer_id.clone(),
        None => {
            let ensured = ensure_target_layer(&mut manager)?;
            if let EnsuredLayer::Created { layer_id, tier, .. } = &ensured {
                if !json {
                    println!(
                        "Created writable layer `{}` in tier `{}`.",
                        layer_id.as_str(),
                        tier.as_str()
                    );
                }
            }
            ensured.layer_id().clone()
        }
    };

    let timeline_db = manager.open_timeline().map_err(|e| CliError::IngestCommits {
        reason: format!("failed to open timeline: {e}"),
    })?;
    let timeline = Timeline::from_db(timeline_db).map_err(|e| CliError::IngestCommits {
        reason: format!("failed to load timeline: {e}"),
    })?;
    let mut stack = manager.build_layer_stack().map_err(|e| CliError::IngestCommits {
        reason: format!("failed to build layer stack: {e}"),
    })?;
    stack.set_timeline(Arc::new(timeline));
    if routed_layer.is_some() {
        ingest_route::declare_routed_layer_indexes(&stack, &layer_id);
    }

    let embedding_config_id = manager
        .registry()
        .and_then(|r| r.current_embedding_config_id().ok().flatten());

    let total = filtered.len();
    let mut processed = 0usize;
    let mut already_ingested = 0usize;
    let mut errors: Vec<String> = Vec::new();

    for (idx, commit) in filtered.iter().enumerate() {
        let enriched = format_enriched_text(commit, repo_name);
        let canonical_id = build_commit_canonical_id(repo_identity, &commit.sha)?;

        let mut properties: HashMap<String, grafeo::Value> = HashMap::new();
        properties.insert("canonical_id".to_owned(), grafeo::Value::String(canonical_id.into()));
        properties.insert("body".to_owned(), grafeo::Value::String(enriched.into()));
        properties.insert("memory_type".to_owned(), grafeo::Value::String("episodic".into()));
        properties.insert(
            "commit_sha".to_owned(),
            grafeo::Value::String(commit.sha.clone().into()),
        );
        properties.insert(
            "commit_author".to_owned(),
            grafeo::Value::String(commit.author.clone().into()),
        );
        properties.insert(
            "commit_date".to_owned(),
            grafeo::Value::String(commit.date.clone().into()),
        );
        properties.insert(
            "repository".to_owned(),
            grafeo::Value::String(repo_identity.to_owned().into()),
        );
        if let Some(config_id) = embedding_config_id {
            properties.insert("embedding_config_id".to_owned(), grafeo::Value::Int64(config_id));
        }

        let outcome = match stack.insert_node(layer_id.as_str(), "Memory", properties, "ingest-commits") {
            Ok(_) => {
                processed += 1;
                ""
            }
            Err(e) => {
                if matches!(
                    e,
                    elastane_engine::Error::Core(elastane_core::Error::NodeAlreadyExists { .. })
                ) {
                    already_ingested += 1;
                    " (skipped — already ingested)"
                } else {
                    errors.push(format!("{}: {e}", &commit.sha[..7]));
                    " (error)"
                }
            }
        };

        if !json {
            println!(
                "[{}/{}] {} {}{}",
                idx + 1,
                total,
                &commit.sha[..7],
                commit.subject,
                outcome
            );
        }
    }

    // Record the run only when every commit landed. A commit that failed to write is behind the tip otherwise, and no
    // later run would send it. Without a record, the next run walks the same commits again.
    if registry_state {
        let registry = manager.registry().ok_or_else(|| CliError::IngestCommits {
            reason: "registry unavailable after opening database".to_string(),
        })?;
        record_local_run(
            registry,
            &layer_id,
            repo_identity,
            head_sha,
            &resolved_shas(&selected.resent, &[]),
            &errors,
        )?;
    } else if errors.is_empty() {
        save_commit_state(state_path, latest_sha)?;
    }

    if json {
        emit_run_json_local(processed, already_ingested, skipped, &errors, target)?;
    } else {
        println!("\nDone: {processed} commits ingested, {already_ingested} already ingested, {skipped} skipped");
        if !errors.is_empty() {
            eprintln!("{} error(s):", errors.len());
            for err in &errors {
                eprintln!("  {err}");
            }
            eprintln!("The run was not recorded, so the next run sends these commits again.");
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Remote (HTTP) ingestion path
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn run_remote(
    transport: &Transport,
    session_id: Option<&str>,
    base_url: &str,
    repo_name: &str,
    repo_identity: &str,
    selected: &SelectedCommits,
    ingestion_run: &IngestionRunMeta,
    route: &RemoteRoute,
    state_path: &Path,
    json: bool,
) -> CliResult<()> {
    let filtered = selected.filtered.as_slice();
    let latest_sha = selected.latest_sha.as_str();
    let skipped = selected.skipped;
    let total = filtered.len();

    let mut items: Vec<MemoryAddRequest> = Vec::with_capacity(total);
    for commit in filtered {
        let enriched = format_enriched_text(commit, repo_name);
        let canonical_id = build_commit_canonical_id(repo_identity, &commit.sha)?;

        let mut metadata: HashMap<String, serde_json::Value> = HashMap::new();
        metadata.insert("canonical_id".to_string(), serde_json::Value::String(canonical_id));
        metadata.insert("commit_sha".to_string(), serde_json::Value::String(commit.sha.clone()));
        metadata.insert(
            "commit_author".to_string(),
            serde_json::Value::String(commit.author.clone()),
        );
        metadata.insert(
            "commit_date".to_string(),
            serde_json::Value::String(commit.date.clone()),
        );
        metadata.insert(
            "repository".to_string(),
            serde_json::Value::String(repo_identity.to_owned()),
        );

        items.push(MemoryAddRequest {
            content: enriched,
            canonical_id: None,
            layer_id: None,
            actor: "ingest-commits".to_string(),
            memory_type: Some("episodic".to_string()),
            metadata: Some(metadata),
            infer: Some(false),
            decree_strength: None,
            write_revision: None,
        });
    }

    let mut chunk_count = 0usize;
    let mut already_ingested = 0usize;
    let mut sub_batches_sent = 0usize;
    // Commits a secret scan rejected. The rejection fails the one commit and not the batch, so the run goes on.
    let mut rejected: Vec<String> = Vec::new();

    if !json {
        info!(
            commits = total,
            base_url = %base_url,
            run_uuid = %ingestion_run.run_uuid,
            "posting commits to /memory/add-batch",
        );
    }

    for (batch_index, batch) in items.chunks(REMOTE_BATCH_SIZE).enumerate() {
        let request = MemoryAddBatchRequest {
            items: batch.to_vec(),
            ingestion_run: Some(ingestion_run.clone()),
            dry_run: false,
            write_revision: None,
            routing: route.routing.clone(),
            tip: None,
            doc_files: Vec::new(),
        };
        let bytes = post_json(transport, "/memory/add-batch", &request, session_id)
            .await
            .map_err(|m| CliError::Server { reason: m })?;
        let response: MemoryAddBatchResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
            reason: format!("failed to parse /memory/add-batch response: {e}"),
        })?;

        for (position, result) in response.results.iter().enumerate() {
            if result.rejection.is_some() {
                if let Some(commit) = filtered.get(batch_index * REMOTE_BATCH_SIZE + position) {
                    rejected.push(commit.sha.clone());
                }
                continue;
            }
            match result.upsert_outcome {
                Some(UpsertOutcome::Unchanged) => already_ingested += 1,
                _ => chunk_count += 1,
            }
        }

        sub_batches_sent += 1;
    }

    // All sub-batches succeeded (any HTTP error would have early-returned via `?`), so the run can be recorded.
    if route.server_holds_state() {
        // The tip goes last, in a batch of its own. Only then does the client know every rejected commit, and a
        // rejected commit left out of the list would never be sent again.
        let resolved = resolved_shas(&selected.resent, &rejected);
        // The server caps one add's lists. A long list goes in several adds of the same tip, and each add is a union.
        for (rejected_shas, resolved_shas) in split_tip_lists(&rejected, &resolved) {
            let request = MemoryAddBatchRequest {
                items: Vec::new(),
                ingestion_run: Some(ingestion_run.clone()),
                dry_run: false,
                write_revision: None,
                routing: route.routing.clone(),
                tip: Some(TipAdd {
                    repo: repo_identity.to_string(),
                    sha: ingestion_run.source_repo_revision.clone().unwrap_or_default(),
                    rejected_shas,
                    resolved_shas,
                }),
                doc_files: Vec::new(),
            };
            post_json(transport, "/memory/add-batch", &request, session_id)
                .await
                .map_err(|m| CliError::Server { reason: m })?;
        }
    } else {
        // A server that predates routing holds no state, so the run keeps its client file.
        save_commit_state(state_path, latest_sha)?;
    }

    if json {
        emit_run_json_remote(
            chunk_count,
            already_ingested,
            skipped,
            sub_batches_sent,
            &[],
            &rejected,
            route.target.as_ref(),
        )?;
    } else {
        println!(
            "\nDone: {chunk_count} commits ingested, {already_ingested} already ingested, {skipped} skipped ({sub_batches_sent} sub-batches)"
        );
        if !rejected.is_empty() {
            eprintln!(
                "{} commit(s) were rejected by the secret scan and not ingested: {}. They are sent again on every run.",
                rejected.len(),
                rejected.iter().map(|sha| &sha[..7]).collect::<Vec<_>>().join(", ")
            );
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── parse_diffstat_files ──────────────────────────────────────────

    #[test]
    fn parse_diffstat_files_single() {
        let stat = " src/foo.py | 42 +++\n";
        assert_eq!(parse_diffstat_files(stat), vec!["src/foo.py"]);
    }

    #[test]
    fn parse_diffstat_files_multiple() {
        let stat = " src/a.rs | 10 ++\n src/b.rs | 5 -\n 2 files changed, 10 insertions(+)\n";
        assert_eq!(parse_diffstat_files(stat), vec!["src/a.rs", "src/b.rs"]);
    }

    #[test]
    fn parse_diffstat_files_empty() {
        assert!(parse_diffstat_files("").is_empty());
    }

    #[test]
    fn parse_diffstat_files_binary() {
        let stat = " image.png | Bin 0 -> 1234 bytes\n";
        assert_eq!(parse_diffstat_files(stat), vec!["image.png"]);
    }

    // ── is_trivial ───────────────────────────────────────────────────

    fn make_commit(subject: &str, parents: usize, diffstat: &str) -> Commit {
        Commit {
            sha: "abcdef1234567890".to_string(),
            author: "Test User".to_string(),
            date: "2026-01-01T00:00:00+00:00".to_string(),
            subject: subject.to_string(),
            body: String::new(),
            parents: (0..parents).map(|i| format!("parent{i}")).collect(),
            diffstat: diffstat.to_string(),
        }
    }

    fn skip_set() -> RegexSet {
        RegexSet::new(SKIP_PATTERNS).unwrap()
    }

    #[test]
    fn trivial_merge_commit() {
        let c = make_commit("Merge branch", 2, "");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_fix_typo() {
        let c = make_commit("fix typo in readme", 1, " README.md | 1 +\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_wip() {
        let c = make_commit("wip", 1, " src/foo.rs | 5 ++\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_wip_with_message() {
        let c = make_commit("wip: trying something", 1, " src/foo.rs | 5 ++\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_formatting() {
        let c = make_commit("formatting fixes", 1, " src/foo.rs | 5 ++\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_lint() {
        let c = make_commit("lint cleanup", 1, " src/foo.rs | 5 ++\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_case_insensitive() {
        let c = make_commit("Fix Typo in docs", 1, " docs/api.md | 1 +\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn not_trivial_normal_commit() {
        let c = make_commit("Implement feature X", 1, " src/foo.rs | 50 +++++\n");
        assert!(!is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_only_lock_files() {
        let c = make_commit("Update deps", 1, " Cargo.lock | 100 +++++\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn not_trivial_lock_plus_source() {
        let c = make_commit("Update deps", 1, " Cargo.lock | 100 +++++\n src/lib.rs | 2 +-\n");
        assert!(!is_trivial(&c, &skip_set()));
    }

    #[test]
    fn trivial_only_gitignore() {
        let c = make_commit("Update gitignore", 1, " .gitignore | 1 +\n");
        assert!(is_trivial(&c, &skip_set()));
    }

    #[test]
    fn not_trivial_empty_diffstat() {
        let c = make_commit("Empty commit", 1, "");
        assert!(!is_trivial(&c, &skip_set()));
    }

    // ── filter_commits ───────────────────────────────────────────────

    #[test]
    fn filter_removes_trivial() {
        let commits = vec![
            make_commit("Implement X", 1, " src/x.rs | 10 ++\n"),
            make_commit("wip", 1, " src/y.rs | 1 +\n"),
            make_commit("Add feature Y", 1, " src/y.rs | 20 ++\n"),
        ];
        let (kept, skipped) = filter_commits(commits, false);
        assert_eq!(kept.len(), 2);
        assert_eq!(skipped, 1);
        assert_eq!(kept[0].subject, "Implement X");
        assert_eq!(kept[1].subject, "Add feature Y");
    }

    #[test]
    fn filter_no_filter_keeps_all() {
        let commits = vec![make_commit("wip", 1, ""), make_commit("fix typo", 1, "")];
        let (kept, skipped) = filter_commits(commits, true);
        assert_eq!(kept.len(), 2);
        assert_eq!(skipped, 0);
    }

    // ── format_enriched_text ─────────────────────────────────────────

    #[test]
    fn format_all_fields() {
        let c = Commit {
            sha: "abcdef1234567890".to_string(),
            author: "Alice".to_string(),
            date: "2026-01-15T10:00:00+00:00".to_string(),
            subject: "Add login".to_string(),
            body: "Adds OAuth support.".to_string(),
            parents: vec!["parent0".to_string()],
            diffstat: " src/auth.rs | 50 +++++\n 1 file changed\n".to_string(),
        };
        let text = format_enriched_text(&c, "my-project");
        assert!(text.starts_with("[Commit: abcdef1]"));
        assert!(text.contains("[Author: Alice]"));
        assert!(text.contains("[Repository: my-project]"));
        assert!(text.contains("Subject: Add login"));
        assert!(text.contains("Body:\nAdds OAuth support."));
        assert!(text.contains("Files changed:\n"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn format_no_body() {
        let c = Commit {
            sha: "abcdef1234567890".to_string(),
            author: "Bob".to_string(),
            date: "2026-01-15T10:00:00+00:00".to_string(),
            subject: "Quick fix".to_string(),
            body: String::new(),
            parents: vec!["parent0".to_string()],
            diffstat: " src/fix.rs | 1 +\n".to_string(),
        };
        let text = format_enriched_text(&c, "proj");
        assert!(!text.contains("Body:"));
    }

    #[test]
    fn format_no_diffstat() {
        let c = Commit {
            sha: "abcdef1234567890".to_string(),
            author: "Bob".to_string(),
            date: "2026-01-15T10:00:00+00:00".to_string(),
            subject: "Empty".to_string(),
            body: String::new(),
            parents: vec!["parent0".to_string()],
            diffstat: String::new(),
        };
        let text = format_enriched_text(&c, "proj");
        assert!(!text.contains("Files changed:"));
    }

    #[test]
    fn format_sha_truncated_to_seven() {
        let c = make_commit("Test", 1, "");
        let text = format_enriched_text(&c, "repo");
        assert!(text.contains("[Commit: abcdef1]"));
        assert!(!text.contains("abcdef12"));
    }

    // ── commit state ─────────────────────────────────────────────────

    #[test]
    fn commit_state_path_format() {
        let path = commit_state_path(Path::new("/data/db"), "my-repo");
        assert_eq!(path, PathBuf::from("/data/db/.commit-state-my-repo.json"));
    }

    #[test]
    fn remote_commit_state_filename_format() {
        // Remote-mode filename has no leading dot and no `-state-` infix —
        // the per-instance directory provides the namespace, and the bare
        // prefix groups it next to the `instance.json` sidecar.
        assert_eq!(remote_commit_state_filename("my-repo"), "commit-my-repo.json");
    }

    #[test]
    fn load_commit_state_missing_file() {
        assert!(load_commit_state(Path::new("/nonexistent/path.json")).is_none());
    }

    #[test]
    fn commit_state_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".commit-state-test.json");
        let sha = "abc123def456";

        save_commit_state(&path, sha).unwrap();
        let loaded = load_commit_state(&path);
        assert_eq!(loaded.as_deref(), Some(sha));
    }

    // ── integration: read_commits from real git repo ─────────────────

    #[test]
    fn read_commits_from_temp_repo() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();

        // Init repo and create commits.
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.email", "test@test.com"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(repo)
            .output()
            .unwrap();

        std::fs::write(repo.join("a.txt"), "hello").unwrap();
        std::process::Command::new("git")
            .args(["add", "a.txt"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "First commit"])
            .current_dir(repo)
            .output()
            .unwrap();

        std::fs::write(repo.join("b.txt"), "world").unwrap();
        std::process::Command::new("git")
            .args(["add", "b.txt"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "Second commit"])
            .current_dir(repo)
            .output()
            .unwrap();

        let commits = read_commits(repo, &[]).unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].subject, "First commit");
        assert_eq!(commits[1].subject, "Second commit");
        assert_eq!(commits[0].author, "Test");
        assert!(commits[0].parents.is_empty()); // root commit
        assert_eq!(commits[1].parents.len(), 1);
        assert!(!commits[0].diffstat.is_empty());
    }

    #[test]
    fn read_commits_with_revision_range() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();

        std::process::Command::new("git")
            .args(["init"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.email", "test@test.com"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(repo)
            .output()
            .unwrap();

        // Create 3 commits, then use range to get only the last one.
        for i in 1..=3 {
            let file = format!("{i}.txt");
            std::fs::write(repo.join(&file), format!("content {i}")).unwrap();
            std::process::Command::new("git")
                .args(["add", &file])
                .current_dir(repo)
                .output()
                .unwrap();
            std::process::Command::new("git")
                .args(["commit", "-m", &format!("Commit {i}")])
                .current_dir(repo)
                .output()
                .unwrap();
        }

        // Get the SHA of the second commit.
        let output = std::process::Command::new("git")
            .args(["log", "--format=%H", "--reverse"])
            .current_dir(repo)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let shas: Vec<&str> = stdout.trim().lines().collect();
        assert_eq!(shas.len(), 3);

        let range = format!("{}..HEAD", shas[1]);
        let commits = read_commits(repo, &[range]).unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].subject, "Commit 3");
    }

    #[test]
    fn sha_exists_valid_and_invalid() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();

        std::process::Command::new("git")
            .args(["init"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.email", "test@test.com"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(repo)
            .output()
            .unwrap();

        std::fs::write(repo.join("f.txt"), "x").unwrap();
        std::process::Command::new("git")
            .args(["add", "f.txt"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["commit", "-m", "test"])
            .current_dir(repo)
            .output()
            .unwrap();

        let output = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(repo)
            .output()
            .unwrap();
        let sha = String::from_utf8(output.stdout).unwrap().trim().to_string();

        let present = commits_present(repo, &[sha.clone(), "0".repeat(40)]).unwrap();
        assert!(present.contains(&sha));
        assert_eq!(present.len(), 1, "an absent SHA is not present");
    }

    // ── the walk: HEAD --not <tips> ─────────────────────────────────

    fn git_out(repo: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(repo)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    /// Writes a file, commits it, and returns the new commit's SHA.
    fn commit_file(repo: &Path, name: &str) -> String {
        std::fs::write(repo.join(name), name).unwrap();
        git_out(repo, &["add", name]);
        git_out(repo, &["commit", "--quiet", "-m", &format!("add {name}")]);
        git_out(repo, &["rev-parse", "HEAD"])
    }

    fn tip(sha: &str, missing: &[&str]) -> IngestTipDto {
        IngestTipDto {
            sha: sha.to_string(),
            known_missing: missing.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn catch_up(repo: &Path, tips: &[IngestTipDto]) -> CliResult<Option<SelectedCommits>> {
        select_commits(&SelectionInputs {
            repo_path: repo,
            mode: IngestMode::CatchUp,
            no_filter: true,
            source: CatchUpSource::Held(tips),
        })
    }

    fn subjects(selected: &SelectedCommits) -> Vec<&str> {
        selected.filtered.iter().map(|c| c.subject.as_str()).collect()
    }

    #[test]
    fn a_blob_is_not_a_commit() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        let commit = commit_file(dir.path(), "a.txt");
        let blob = git_out(dir.path(), &["rev-parse", "HEAD:a.txt"]);
        let tree = git_out(dir.path(), &["rev-parse", "HEAD^{tree}"]);

        let present = commits_present(dir.path(), &[commit.clone(), blob, tree, "HEAD".to_string()]).unwrap();

        assert_eq!(present, HashSet::from([commit]));
    }

    #[test]
    fn the_walk_stops_at_the_tips_the_clone_has() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        commit_file(dir.path(), "one");
        let two = commit_file(dir.path(), "two");
        commit_file(dir.path(), "three");

        let selected = catch_up(dir.path(), &[tip(&two, &[])]).unwrap().unwrap();

        assert_eq!(subjects(&selected), vec!["add three"]);
    }

    #[test]
    fn a_tip_the_clone_lacks_only_widens_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        commit_file(dir.path(), "one");
        commit_file(dir.path(), "two");
        let unpushed = "a".repeat(40);

        let selected = catch_up(dir.path(), &[tip(&unpushed, &[])]).unwrap().unwrap();

        assert_eq!(subjects(&selected), vec!["add one", "add two"]);
    }

    #[test]
    fn several_tips_each_cut_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        let one = commit_file(dir.path(), "one");
        commit_file(dir.path(), "two");
        let three = commit_file(dir.path(), "three");
        commit_file(dir.path(), "four");

        let selected = catch_up(dir.path(), &[tip(&one, &[]), tip(&three, &[])])
            .unwrap()
            .unwrap();

        assert_eq!(subjects(&selected), vec!["add four"]);
    }

    #[test]
    fn known_missing_commits_are_sent_again_before_the_range() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        let one = commit_file(dir.path(), "one");
        let two = commit_file(dir.path(), "two");
        commit_file(dir.path(), "three");

        // `one` was rejected on an earlier run whose tip was `two`. It is behind the tip, so only the known-missing
        // list brings it back.
        let selected = catch_up(dir.path(), &[tip(&two, &[&one])]).unwrap().unwrap();

        assert_eq!(subjects(&selected), vec!["add one", "add three"]);
        assert_eq!(selected.resent, HashSet::from([one]));
    }

    #[test]
    fn a_known_missing_commit_the_clone_lacks_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        let one = commit_file(dir.path(), "one");
        let gone = "b".repeat(40);

        let selected = catch_up(dir.path(), &[tip(&one, &[&gone])]).unwrap();

        assert!(selected.is_none(), "nothing to walk and nothing to send again");
    }

    #[test]
    fn a_head_that_is_already_a_tip_has_nothing_to_walk() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        let head = commit_file(dir.path(), "one");

        assert!(catch_up(dir.path(), &[tip(&head, &[])]).unwrap().is_none());
    }

    #[test]
    fn merged_feature_commits_reach_a_target_whose_tips_lack_them() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        git_out(dir.path(), &["checkout", "--quiet", "-b", "main"]);
        let base = commit_file(dir.path(), "base");
        git_out(dir.path(), &["checkout", "--quiet", "-b", "feature"]);
        commit_file(dir.path(), "feature-work");
        git_out(dir.path(), &["checkout", "--quiet", "main"]);
        commit_file(dir.path(), "main-work");
        git_out(
            dir.path(),
            &["merge", "--quiet", "--no-ff", "-m", "merge feature", "feature"],
        );

        // The main target's only tip is the commit before the feature work. The feature run's tip belongs to a
        // different target, so it cannot hide the feature commit from this walk.
        let selected = catch_up(dir.path(), &[tip(&base, &[])]).unwrap().unwrap();

        assert!(
            subjects(&selected).contains(&"add feature-work"),
            "{:?}",
            subjects(&selected)
        );
        assert!(subjects(&selected).contains(&"add main-work"));
    }

    #[test]
    fn a_known_missing_commit_the_filter_drops_is_resolved() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        commit_file(dir.path(), "one");
        // A commit with a trivial subject. It was rejected once, so it is known-missing, and the filter now drops it.
        std::fs::write(dir.path().join("w.txt"), "w").unwrap();
        git_out(dir.path(), &["add", "w.txt"]);
        git_out(dir.path(), &["commit", "--quiet", "-m", "wip"]);
        let wip = git_out(dir.path(), &["rev-parse", "HEAD"]);
        let two = commit_file(dir.path(), "two");
        commit_file(dir.path(), "three");

        let selected = select_commits(&SelectionInputs {
            repo_path: dir.path(),
            mode: IngestMode::CatchUp,
            no_filter: false,
            source: CatchUpSource::Held(&[tip(&two, &[&wip])]),
        })
        .unwrap()
        .unwrap();

        assert!(selected.resent.contains(&wip));
        assert!(!selected.filtered.iter().any(|c| c.sha == wip), "the filter drops it");
        assert_eq!(resolved_shas(&selected.resent, &[]), vec![wip.clone()]);
        // One rejected again stays out of the resolved list.
        assert!(resolved_shas(&selected.resent, &[wip]).is_empty());
    }

    #[test]
    fn long_tip_lists_split_into_adds_the_server_accepts() {
        let cap = elastane_core::MAX_KNOWN_MISSING;
        let list = |n: usize| (0..n).map(|i| format!("{i:040x}")).collect::<Vec<_>>();

        let one = split_tip_lists(&[], &[]);
        assert_eq!(one.len(), 1, "the tip itself is always recorded");

        let pieces = split_tip_lists(&list(cap + 5), &list(2 * cap + 1));
        assert_eq!(pieces.len(), 3);
        assert!(pieces.iter().all(|(r, z)| r.len() <= cap && z.len() <= cap));
        assert_eq!(pieces.iter().map(|(r, _)| r.len()).sum::<usize>(), cap + 5);
        assert_eq!(pieces.iter().map(|(_, z)| z.len()).sum::<usize>(), 2 * cap + 1);
    }

    fn registry_with_layer() -> (elastane_core::LayerRegistry, LayerId) {
        use elastane_core::{TierConfigMap, TierHierarchy, TierName};
        let registry = elastane_core::LayerRegistry::in_memory().unwrap();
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

    #[test]
    fn a_local_run_with_write_errors_records_no_tip() {
        let (registry, layer) = registry_with_layer();
        let head = "a".repeat(40);
        let errors = vec!["abc1234: write failed".to_string()];

        let recorded = record_local_run(&registry, &layer, "fixture/repo", &head, &[], &errors).unwrap();

        assert!(!recorded);
        assert!(registry.list_ingest_tips(&layer, "fixture/repo").unwrap().is_empty());
    }

    #[test]
    fn a_clean_local_run_records_its_tip_however_many_commits_it_resolved() {
        let (registry, layer) = registry_with_layer();
        let head = "a".repeat(40);
        // More resolved commits than one add may carry. The run must still record, and not wedge on the cap.
        let resolved: Vec<String> = (0..elastane_core::MAX_KNOWN_MISSING + 10)
            .map(|i| format!("{i:040x}"))
            .collect();

        assert!(record_local_run(&registry, &layer, "fixture/repo", &head, &resolved, &[]).unwrap());

        let tips = registry.list_ingest_tips(&layer, "fixture/repo").unwrap();
        assert_eq!(tips.len(), 1);
        assert_eq!(tips[0].sha, head);
    }

    // ── the shallow boundary ────────────────────────────────────────

    fn shallow_clone(source: &Path, depth: u32) -> tempfile::TempDir {
        let clone = tempfile::tempdir().unwrap();
        let url = format!("file://{}", source.display());
        git_out(
            clone.path(),
            &["clone", "--quiet", "--depth", &depth.to_string(), &url, "."],
        );
        git_out(clone.path(), &["config", "user.email", "test@test.com"]);
        git_out(clone.path(), &["config", "user.name", "Test"]);
        clone
    }

    #[test]
    fn a_walk_that_reaches_the_shallow_boundary_fails_loudly() {
        let source = tempfile::tempdir().unwrap();
        init_test_repo(source.path());
        commit_file(source.path(), "one");
        commit_file(source.path(), "two");
        commit_file(source.path(), "three");
        let clone = shallow_clone(source.path(), 1);

        let err = catch_up(clone.path(), &[])
            .err()
            .expect("a full walk of a depth-1 clone must fail");

        let message = err.to_string();
        assert!(message.contains("fetch-depth: 0"), "{message}");
        assert!(message.contains("git fetch --unshallow"), "{message}");
    }

    #[test]
    fn a_walk_that_stops_before_the_boundary_passes() {
        let source = tempfile::tempdir().unwrap();
        init_test_repo(source.path());
        commit_file(source.path(), "one");
        let two = commit_file(source.path(), "two");
        commit_file(source.path(), "three");
        // Depth 2 holds `three` and `two`. `two` is the boundary, and a tip at `two` keeps it out of the walk.
        let clone = shallow_clone(source.path(), 2);

        let selected = catch_up(clone.path(), &[tip(&two, &[])]).unwrap().unwrap();

        assert_eq!(subjects(&selected), vec!["add three"]);
    }

    #[test]
    fn a_bulk_walk_of_a_shallow_clone_fails_too() {
        let source = tempfile::tempdir().unwrap();
        init_test_repo(source.path());
        commit_file(source.path(), "one");
        commit_file(source.path(), "two");
        let clone = shallow_clone(source.path(), 1);

        let result = select_commits(&SelectionInputs {
            repo_path: clone.path(),
            mode: IngestMode::Bulk,
            no_filter: true,
            source: CatchUpSource::Held(&[]),
        });

        assert!(result.is_err());
    }

    #[test]
    fn a_full_clone_has_no_boundary() {
        let dir = tempfile::tempdir().unwrap();
        init_test_repo(dir.path());
        commit_file(dir.path(), "one");

        assert!(shallow_boundary(dir.path()).unwrap().is_empty());
    }

    // ── normalize_origin_url ─────────────────────────────────────────

    #[test]
    fn normalize_ssh_scp_form() {
        assert_eq!(
            normalize_origin_url("git@github.com:foo/bar.git").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_ssh_explicit() {
        assert_eq!(
            normalize_origin_url("ssh://git@github.com/foo/bar.git").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_https_with_git_suffix() {
        assert_eq!(
            normalize_origin_url("https://github.com/foo/bar.git").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_https_no_suffix() {
        assert_eq!(
            normalize_origin_url("https://github.com/foo/bar").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_https_trailing_slash() {
        assert_eq!(
            normalize_origin_url("https://github.com/foo/bar/").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_multilevel_path() {
        assert_eq!(
            normalize_origin_url("https://gitlab.com/group/subgroup/project.git").unwrap(),
            "gitlab.com/group/subgroup/project"
        );
    }

    #[test]
    fn normalize_strips_userinfo() {
        assert_eq!(
            normalize_origin_url("https://user:token@github.com/foo/bar.git").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_strips_port() {
        assert_eq!(
            normalize_origin_url("https://github.com:443/foo/bar.git").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_lowercases_host_preserves_path_case() {
        assert_eq!(
            normalize_origin_url("https://GitHub.COM/foo/Bar.git").unwrap(),
            "github.com/foo/Bar"
        );
    }

    #[test]
    fn normalize_ssh_and_https_collapse() {
        let ssh = normalize_origin_url("git@github.com:foo/bar.git").unwrap();
        let https = normalize_origin_url("https://github.com/foo/bar.git").unwrap();
        assert_eq!(ssh, https);
    }

    #[test]
    fn normalize_strips_query_and_fragment() {
        assert_eq!(
            normalize_origin_url("https://github.com/foo/bar.git?ref=main").unwrap(),
            "github.com/foo/bar"
        );
        assert_eq!(
            normalize_origin_url("https://github.com/foo/bar.git#frag").unwrap(),
            "github.com/foo/bar"
        );
    }

    #[test]
    fn normalize_rejects_empty() {
        assert!(normalize_origin_url("").is_err());
        assert!(normalize_origin_url("   ").is_err());
    }

    #[test]
    fn normalize_rejects_no_path() {
        let err = normalize_origin_url("https://github.com").unwrap_err();
        assert!(err.contains("no path") || err.contains("owner/repo"), "got: {err}");
    }

    #[test]
    fn normalize_rejects_single_segment() {
        let err = normalize_origin_url("https://github.com/foo").unwrap_err();
        assert!(err.contains("owner/repo"), "got: {err}");
    }

    #[test]
    fn normalize_rejects_unsupported_scheme() {
        let err = normalize_origin_url("ftp://example.com/foo/bar").unwrap_err();
        assert!(err.contains("scheme"), "got: {err}");
    }

    #[test]
    fn normalize_rejects_local_path() {
        let err = normalize_origin_url("/srv/repos/bar.git").unwrap_err();
        assert!(err.contains("local") && err.contains("--repo-name"), "got: {err}");
    }

    #[test]
    fn normalize_rejects_file_url() {
        let err = normalize_origin_url("file:///srv/repos/bar.git").unwrap_err();
        assert!(err.contains("local") && err.contains("--repo-name"), "got: {err}");
    }

    #[test]
    fn normalize_rejects_dot_git_only_segment() {
        let err = normalize_origin_url("https://github.com/foo/.git").unwrap_err();
        assert!(err.contains("empty repo segment"), "got: {err}");
    }

    // ── parse_repo_name ──────────────────────────────────────────────

    #[test]
    fn repo_name_accepts_simple() {
        assert_eq!(parse_repo_name("my-repo").unwrap(), "my-repo");
    }

    #[test]
    fn repo_name_rejects_empty() {
        assert!(parse_repo_name("").is_err());
    }

    #[test]
    fn repo_name_accepts_exactly_256_bytes() {
        let s = "a".repeat(REPO_NAME_BYTE_CAP);
        assert_eq!(parse_repo_name(&s).unwrap().len(), REPO_NAME_BYTE_CAP);
    }

    #[test]
    fn repo_name_rejects_over_cap() {
        let s = "a".repeat(REPO_NAME_BYTE_CAP + 1);
        let err = parse_repo_name(&s).unwrap_err();
        assert!(err.contains("256"), "got: {err}");
    }

    // ── build_commit_canonical_id ───────────────────────────────────

    #[test]
    fn canonical_id_typical_shape() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let id = build_commit_canonical_id("github.com/foo/bar", sha).unwrap();
        assert_eq!(id, format!("ingest:commit:github.com/foo/bar:{sha}"));
    }

    #[test]
    fn canonical_id_uses_override_identity_verbatim() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let id = build_commit_canonical_id("custom-name", sha).unwrap();
        assert_eq!(id, format!("ingest:commit:custom-name:{sha}"));
    }

    #[test]
    fn canonical_id_accepts_at_cap_boundary() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let fixed = COMMIT_CANONICAL_ID_PREFIX.len() + 1 + sha.len();
        let identity = "x".repeat(COMMIT_CANONICAL_ID_BYTE_CAP - fixed);
        let id = build_commit_canonical_id(&identity, sha).unwrap();
        assert_eq!(id.len(), COMMIT_CANONICAL_ID_BYTE_CAP);
    }

    #[test]
    fn canonical_id_rejects_over_cap_repo_identity() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let identity = "x".repeat(COMMIT_CANONICAL_ID_BYTE_CAP);
        let err = build_commit_canonical_id(&identity, sha).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("repo_identity"), "got: {msg}");
        assert!(msg.contains("2048"), "got: {msg}");
    }

    #[test]
    fn canonical_id_rejects_over_cap_commit_sha() {
        let sha = "a".repeat(COMMIT_CANONICAL_ID_BYTE_CAP);
        let err = build_commit_canonical_id("github.com/foo/bar", &sha).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("commit_sha"), "got: {msg}");
        assert!(msg.contains("2048"), "got: {msg}");
    }

    #[test]
    fn canonical_id_ssh_and_https_collapse() {
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let ssh_norm = normalize_origin_url("git@github.com:foo/bar.git").unwrap();
        let https_norm = normalize_origin_url("https://github.com/foo/bar.git").unwrap();
        let ssh_id = build_commit_canonical_id(&ssh_norm, sha).unwrap();
        let https_id = build_commit_canonical_id(&https_norm, sha).unwrap();
        assert_eq!(ssh_id, https_id);
    }

    #[test]
    fn repo_name_byte_cap_uses_bytes_not_chars() {
        // 200 chars of 3-byte UTF-8 = 600 bytes — over the 256-byte cap.
        let s = "日".repeat(200);
        assert_eq!(s.chars().count(), 200);
        assert!(s.len() > REPO_NAME_BYTE_CAP);
        assert!(parse_repo_name(&s).is_err());
    }

    // ── integration: extract_normalized_origin and resolve_repo_identity ──

    fn init_test_repo(repo: &Path) {
        std::process::Command::new("git")
            .args(["init"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.email", "test@test.com"])
            .current_dir(repo)
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args(["config", "user.name", "Test"])
            .current_dir(repo)
            .output()
            .unwrap();
    }

    fn add_origin(repo: &Path, url: &str) {
        std::process::Command::new("git")
            .args(["remote", "add", "origin", url])
            .current_dir(repo)
            .output()
            .unwrap();
    }

    #[test]
    fn extract_origin_from_real_repo_https() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "https://github.com/foo/bar.git");

        let result = extract_normalized_origin(repo).unwrap();
        assert_eq!(result, Some("github.com/foo/bar".to_string()));
    }

    #[test]
    fn extract_origin_from_real_repo_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "git@github.com:foo/bar.git");

        let result = extract_normalized_origin(repo).unwrap();
        assert_eq!(result, Some("github.com/foo/bar".to_string()));
    }

    #[test]
    fn extract_origin_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);

        let result = extract_normalized_origin(repo).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn extract_origin_rejects_unparseable() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        // A URL that parses as URL-style but has only one path segment.
        add_origin(repo, "https://github.com/foo");

        let err = extract_normalized_origin(repo).unwrap_err();
        let reason = format!("{err}");
        assert!(reason.contains("owner/repo"), "got: {reason}");
        assert!(reason.contains("--repo-name"), "got: {reason}");
    }

    #[test]
    fn resolve_repo_identity_prefers_override() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "https://github.com/foo/bar.git");

        let result = resolve_repo_identity(repo, Some("custom-name")).unwrap();
        assert_eq!(result, "custom-name");
    }

    #[test]
    fn resolve_repo_identity_uses_origin_when_no_override() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "https://github.com/foo/bar.git");

        let result = resolve_repo_identity(repo, None).unwrap();
        assert_eq!(result, "github.com/foo/bar");
    }

    #[test]
    fn resolve_repo_identity_errors_when_neither() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);

        let err = resolve_repo_identity(repo, None).unwrap_err();
        let reason = format!("{err}");
        assert!(reason.contains("git remote add origin"), "got: {reason}");
        assert!(reason.contains("--repo-name"), "got: {reason}");
    }

    // ── resolve_head_sha ────────────────────────────────────────────────

    #[test]
    fn resolve_head_sha_returns_sha_in_repo() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);

        std::fs::write(repo.join("a.txt"), "x").unwrap();
        std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(repo)
            .output()
            .unwrap();
        let commit = std::process::Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(repo)
            .output()
            .unwrap();
        if !commit.status.success() {
            return;
        }

        let sha = resolve_head_sha(repo).expect("HEAD must resolve in a repo with one commit");
        assert_eq!(sha.len(), 40, "git rev-parse HEAD returns a 40-char SHA");
        assert!(sha.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn resolve_head_sha_errors_outside_repo() {
        let dir = tempfile::tempdir().unwrap();
        // Tempdir is not a git repo; rev-parse must fail loudly.
        let err = resolve_head_sha(dir.path()).unwrap_err();
        let reason = format!("{err}");
        assert!(reason.contains("git"), "got: {reason}");
    }

    // ── IngestionRunMeta validation round-trip ──────────────────────────

    #[test]
    fn minted_run_uuid_is_valid_per_protocol_validation() {
        // Sanity: a freshly minted UUID + an argv subset shaped like
        // ingest-commits' whitelist round-trips through the protocol's
        // validator that the server applies on every batch.
        let meta = IngestionRunMeta {
            run_uuid: uuid::Uuid::new_v4().to_string(),
            source_repo_revision: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            argv: vec![
                "--catch-up".to_string(),
                "--instance".to_string(),
                "https://elastane.example.com".to_string(),
            ],
        };
        meta.validate().expect("freshly minted IngestionRunMeta must validate");
    }
}
