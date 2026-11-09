//! Repo identity: the normalized origin URL, or `--repo-name`, that names a git repo across machines.
//!
//! `ingest-commits` keys its commit IDs by it, and `ingest-docs` keys the repo-scoped doc IDs and the doc skip records
//! by it. Both commands read it through this one module, so a repo has one identity whichever command ran.
//!
//! The first segment of a repo-scoped or corpus-scoped doc ID starts with a marker. A marker contains `/`, which no
//! directory basename can, so a first segment of one form never equals one of another. A repo identity, a corpus name,
//! and a page-ID source system that start with a marker are refused.

use std::path::Path;

use crate::ingest_route::RunKind;
use crate::{CliError, CliResult};

/// Maximum byte length accepted for `--repo-name`.
pub(crate) const REPO_NAME_BYTE_CAP: usize = elastane_core::REPO_NAME_BYTE_CAP;

/// Maximum byte length accepted for an auto-derived normalized origin.
const NORMALIZED_ORIGIN_BYTE_CAP: usize = 512;

/// The start of the first segment of a repo-scoped doc ID, such as `@repo/github.com/org/web`.
pub(crate) const REPO_MARKER: &str = elastane_core::DOC_REPO_MARKER;

/// The start of the first segment of a corpus-scoped doc ID, such as `@corpus/wiki`.
pub(crate) const CORPUS_MARKER: &str = elastane_core::DOC_CORPUS_MARKER;

/// Refuses a value that starts with a doc-ID marker, naming the flag or field it came from.
///
/// A normalized origin cannot start with `@`, so only a `--repo-name` or a `source_system` can. Values such as
/// `@acme/web` stay allowed.
pub(crate) fn reject_marker(label: &str, value: &str) -> Result<(), String> {
    for marker in [REPO_MARKER, CORPUS_MARKER] {
        if value.starts_with(marker) {
            return Err(format!(
                "{label} `{value}` starts with `{marker}`, which marks a doc ID's first segment. Pick a value that \
                 does not start with `{REPO_MARKER}` or `{CORPUS_MARKER}`"
            ));
        }
    }
    Ok(())
}

/// Refuses a value that holds `:` where it lands in a doc ID.
///
/// A doc ID is split on `:`, so a colon in a keying segment would fork the page key. Commit IDs are never parsed, so a
/// commit `--repo-name` may hold one. Only the doc path calls this.
pub(crate) fn reject_doc_id_colon(label: &str, value: &str) -> Result<(), String> {
    if value.contains(':') {
        return Err(format!(
            "{label} `{value}` contains a `:`, which separates doc ID segments. A repo name used in doc IDs must be \
             colon-free"
        ));
    }
    Ok(())
}

/// Clap value parser for `--repo-name`. Enforces the 256-byte cap and rejects empty values and doc-ID markers.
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
    reject_marker("--repo-name", s)?;
    Ok(s.to_string())
}

/// Normalize a git origin URL to `host/owner/repo` form.
///
/// Accepts ssh (scp-style and `ssh://`), git, http(s) URLs. Strips userinfo, port,
/// query, fragment, trailing slash, and a `.git` suffix on the final path segment.
/// Lowercases the host; preserves the case of owner/repo segments. Rejects local
/// filesystem paths (including `file://`) — operators must use `--repo-name` instead.
pub(crate) fn normalize_origin_url(raw: &str) -> Result<String, String> {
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
/// origin URL, or when the normalized form exceeds the 512-byte cap. `kind` names
/// the command in the errors that are not git's.
pub(crate) fn extract_normalized_origin(kind: RunKind, repo_path: &Path) -> CliResult<Option<String>> {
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

    let normalized = normalize_origin_url(raw).map_err(|reason| {
        kind.error(format!(
            "failed to normalize origin URL `{raw}`: {reason}. Pass --repo-name <value> to override"
        ))
    })?;

    if normalized.len() > NORMALIZED_ORIGIN_BYTE_CAP {
        return Err(kind.error(format!(
            "normalized origin `{normalized}` is {} bytes, exceeds {}-byte cap. \
This indicates an unusual origin URL — investigate `git remote get-url origin` rather than working around it. \
If the value is intentional, pass --repo-name <value> (max {} bytes) to override",
            normalized.len(),
            NORMALIZED_ORIGIN_BYTE_CAP,
            REPO_NAME_BYTE_CAP
        )));
    }

    Ok(Some(normalized))
}

/// Find the repository identity used for deterministic canonical IDs, when there is one.
///
/// Precedence: explicit `--repo-name` overrides origin. With neither, the answer is `None`, and the caller decides
/// whether that is fatal. A commit run needs an identity. A doc run falls back to the legacy form for a run that
/// writes the principal's own layer.
pub(crate) fn find_repo_identity(
    kind: RunKind,
    repo_path: &Path,
    repo_name_override: Option<&str>,
) -> CliResult<Option<String>> {
    if let Some(name) = repo_name_override {
        return Ok(Some(name.to_string()));
    }
    extract_normalized_origin(kind, repo_path)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn a_normalized_origin_never_starts_with_a_marker() {
        // The host is taken after the last `@` in the authority, so no origin begins with `@`.
        for raw in [
            "https://@host@github.com/foo/bar.git",
            "git@github.com:foo/bar.git",
            "ssh://user:@repo@github.com/foo/bar",
        ] {
            let id = normalize_origin_url(raw).unwrap();
            assert!(!id.starts_with('@'), "{raw} gave {id}");
        }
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

    #[test]
    fn repo_name_byte_cap_uses_bytes_not_chars() {
        // 200 chars of 3-byte UTF-8 = 600 bytes — over the 256-byte cap.
        let s = "日".repeat(200);
        assert_eq!(s.chars().count(), 200);
        assert!(s.len() > REPO_NAME_BYTE_CAP);
        assert!(parse_repo_name(&s).is_err());
    }

    #[test]
    fn repo_name_refuses_the_doc_id_markers_and_keeps_similar_values() {
        for bad in ["@repo/github.com/o/r", "@repo/x", "@corpus/wiki", "@corpus/"] {
            let err = parse_repo_name(bad).unwrap_err();
            assert!(err.contains("--repo-name") && err.contains("marks"), "{bad}: {err}");
        }
        for fine in ["@acme/web", "repo/web", "corpus", "@repo", "x@repo/y"] {
            assert_eq!(parse_repo_name(fine).unwrap(), fine);
        }
    }

    #[test]
    fn a_colon_is_refused_only_where_it_lands_in_a_doc_id() {
        // The flag parser accepts it, since commit IDs are never parsed.
        assert_eq!(parse_repo_name("team:web").unwrap(), "team:web");
        let err = reject_doc_id_colon("--repo-name", "team:web").unwrap_err();
        assert!(err.contains("colon-free"), "{err}");
        assert!(reject_doc_id_colon("--repo-name", "team/web").is_ok());
    }

    #[test]
    fn source_system_values_with_a_marker_are_refused() {
        assert!(reject_marker("source_system", "@corpus/wiki").is_err());
        assert!(reject_marker("source_system", "@repo/x").is_err());
        assert!(reject_marker("source_system", "@acme/wiki").is_ok());
    }

    // ── integration: extract_normalized_origin and find_repo_identity ──

    fn init_test_repo(repo: &Path) {
        std::process::Command::new("git")
            .args(["init"])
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

        let result = extract_normalized_origin(RunKind::Commits, repo).unwrap();
        assert_eq!(result, Some("github.com/foo/bar".to_string()));
    }

    #[test]
    fn extract_origin_from_real_repo_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "git@github.com:foo/bar.git");

        let result = extract_normalized_origin(RunKind::Commits, repo).unwrap();
        assert_eq!(result, Some("github.com/foo/bar".to_string()));
    }

    #[test]
    fn extract_origin_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);

        let result = extract_normalized_origin(RunKind::Commits, repo).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn extract_origin_rejects_unparseable_and_names_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        // A URL that parses as URL-style but has only one path segment.
        add_origin(repo, "https://github.com/foo");

        let err = extract_normalized_origin(RunKind::Docs, repo).unwrap_err();
        assert!(matches!(err, CliError::IngestDocs { .. }), "{err:?}");
        let reason = format!("{err}");
        assert!(reason.contains("owner/repo"), "got: {reason}");
        assert!(reason.contains("--repo-name"), "got: {reason}");
        let err = extract_normalized_origin(RunKind::Commits, repo).unwrap_err();
        assert!(matches!(err, CliError::IngestCommits { .. }), "{err:?}");
    }

    #[test]
    fn find_repo_identity_prefers_override() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "https://github.com/foo/bar.git");

        let result = find_repo_identity(RunKind::Docs, repo, Some("custom-name")).unwrap();
        assert_eq!(result.as_deref(), Some("custom-name"));
    }

    #[test]
    fn find_repo_identity_uses_origin_when_no_override() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);
        add_origin(repo, "https://github.com/foo/bar.git");

        let result = find_repo_identity(RunKind::Docs, repo, None).unwrap();
        assert_eq!(result.as_deref(), Some("github.com/foo/bar"));
    }

    #[test]
    fn find_repo_identity_is_none_with_neither() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        init_test_repo(repo);

        assert_eq!(find_repo_identity(RunKind::Docs, repo, None).unwrap(), None);
    }
}
