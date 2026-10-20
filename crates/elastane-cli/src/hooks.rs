use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{CliError, CliResult};

/// The git hooks that run catch-up ingestion.
///
/// `git merge` runs `post-merge`, not `post-commit`, so both are needed.
const HOOK_NAMES: [&str; 2] = ["post-commit", "post-merge"];
const CRON_MARKER_PREFIX: &str = "# elastane: catch-up";
const SHEBANG: &str = "#!/bin/sh\n";

pub(crate) const DEFAULT_CRON_INTERVAL: u32 = 15;

// ---------------------------------------------------------------------------
// Hook helpers
// ---------------------------------------------------------------------------

/// Return the actual .git directory, following worktree indirection.
fn resolve_git_dir(repo: &Path) -> CliResult<PathBuf> {
    let dot_git = repo.join(".git");
    if !dot_git.exists() {
        return Err(CliError::Hook {
            reason: format!("not a git repository (no .git): {}", repo.display()),
        });
    }
    if dot_git.is_file() {
        // Worktree: .git is a file containing "gitdir: <path>"
        let text = fs::read_to_string(&dot_git).map_err(|e| CliError::Hook {
            reason: format!("failed to read .git file: {e}"),
        })?;
        let text = text.trim();
        let gitdir = text
            .strip_prefix("gitdir:")
            .ok_or_else(|| CliError::Hook {
                reason: format!("unexpected .git file content in {}", repo.display()),
            })?
            .trim();
        let resolved = repo.join(gitdir).canonicalize().map_err(|e| CliError::Hook {
            reason: format!("gitdir target does not exist: {e}"),
        })?;
        if !resolved.is_dir() {
            return Err(CliError::Hook {
                reason: format!("gitdir target is not a directory: {}", resolved.display()),
            });
        }
        return Ok(resolved);
    }
    Ok(dot_git)
}

/// Return the path to `.git/hooks/<name>` for the given repo.
fn hook_path(repo: &Path, name: &str) -> CliResult<PathBuf> {
    let git_dir = resolve_git_dir(repo)?;
    Ok(git_dir.join("hooks").join(name))
}

fn start_marker(name: &str) -> String {
    format!("# >>> elastane {name} hook >>>")
}

fn end_marker(name: &str) -> String {
    format!("# <<< elastane {name} hook <<<")
}

/// Return a command string for invoking elastane.
fn elastane_binary() -> String {
    // We're already running from the Rust binary, so use our own path.
    if let Ok(exe) = std::env::current_exe()
        && let Some(s) = exe.to_str()
    {
        return s.to_string();
    }
    // Fallback: assume it's on PATH.
    "elastane".to_string()
}

/// Generate the marked shell block for one hook file.
pub(crate) fn generate_hook_block(repo: &Path, name: &str) -> CliResult<String> {
    let binary = elastane_binary();
    let abs_repo = repo.canonicalize().map_err(|e| CliError::Hook {
        reason: format!("failed to resolve repo path: {e}"),
    })?;
    let abs_repo = abs_repo.display();
    let start = start_marker(name);
    let end = end_marker(name);
    Ok(format!(
        "{start}\n\
         # Installed by: elastane install-hook\n\
         # To remove: elastane uninstall-hook --repo {abs_repo}\n\
         nohup {binary} ingest-commits --catch-up --repo {abs_repo} >/dev/null 2>&1 &\n\
         {end}\n"
    ))
}

/// Check whether the elastane marker is present in the named hook.
#[allow(dead_code)]
pub(crate) fn is_hook_installed(repo: &Path, name: &str) -> CliResult<bool> {
    let hook = hook_path(repo, name)?;
    if !hook.exists() {
        return Ok(false);
    }
    let content = fs::read_to_string(&hook).map_err(|e| CliError::Hook {
        reason: format!("failed to read hook file: {e}"),
    })?;
    Ok(content.contains(&start_marker(name)))
}

/// Install every elastane hook.
///
/// Each hook file is handled on its own, so re-running on an older install adds the missing hooks and leaves the
/// present ones alone. `done` collects the path of each hook file as it is handled, so a caller can report the hooks
/// already changed when a later one fails.
pub(crate) fn install_hook(repo: &Path, done: &mut Vec<PathBuf>) -> CliResult<()> {
    for name in HOOK_NAMES {
        done.push(install_one(repo, name)?);
    }
    Ok(())
}

/// Install one hook file. Idempotent: does nothing when its marker is present.
fn install_one(repo: &Path, name: &str) -> CliResult<PathBuf> {
    let hook = hook_path(repo, name)?;
    let block = generate_hook_block(repo, name)?;

    if hook.exists() {
        let content = fs::read_to_string(&hook).map_err(|e| CliError::Hook {
            reason: format!("failed to read hook file: {e}"),
        })?;
        if content.contains(&start_marker(name)) {
            // Already installed.
            return Ok(hook);
        }
        // Append to existing hook.
        let mut new_content = content;
        if !new_content.ends_with('\n') {
            new_content.push('\n');
        }
        new_content.push('\n');
        new_content.push_str(&block);
        fs::write(&hook, new_content).map_err(|e| CliError::Hook {
            reason: format!("failed to write hook file: {e}"),
        })?;
    } else {
        // Create hooks directory if needed.
        if let Some(parent) = hook.parent() {
            fs::create_dir_all(parent).map_err(|e| CliError::Hook {
                reason: format!("failed to create hooks directory: {e}"),
            })?;
        }
        let content = format!("{SHEBANG}\n{block}");
        fs::write(&hook, content).map_err(|e| CliError::Hook {
            reason: format!("failed to write hook file: {e}"),
        })?;
    }

    // Ensure executable.
    let metadata = fs::metadata(&hook).map_err(|e| CliError::Hook {
        reason: format!("failed to read hook metadata: {e}"),
    })?;
    let mut perms = metadata.permissions();
    let mode = perms.mode();
    perms.set_mode(mode | 0o111);
    fs::set_permissions(&hook, perms).map_err(|e| CliError::Hook {
        reason: format!("failed to set hook permissions: {e}"),
    })?;

    Ok(hook)
}

/// Remove the elastane block from every hook file.
///
/// `done` collects the names of the hooks it was removed from as it goes, so a caller can report the hooks already
/// changed when a later one fails.
pub(crate) fn uninstall_hook(repo: &Path, done: &mut Vec<&'static str>) -> CliResult<()> {
    for name in HOOK_NAMES {
        if uninstall_one(repo, name)? {
            done.push(name);
        }
    }
    Ok(())
}

/// Remove the elastane block from one hook file. Returns true if removed.
fn uninstall_one(repo: &Path, name: &str) -> CliResult<bool> {
    let hook = hook_path(repo, name)?;
    if !hook.exists() {
        return Ok(false);
    }

    let content = fs::read_to_string(&hook).map_err(|e| CliError::Hook {
        reason: format!("failed to read hook file: {e}"),
    })?;
    let start = start_marker(name);
    let end = end_marker(name);
    if !content.contains(&start) {
        return Ok(false);
    }

    let mut new_lines: Vec<&str> = Vec::new();
    let mut inside_block = false;
    for line in content.lines() {
        if line == start {
            inside_block = true;
            continue;
        }
        if line == end {
            inside_block = false;
            continue;
        }
        if !inside_block {
            new_lines.push(line);
        }
    }

    // Strip trailing blank lines.
    while new_lines.last().is_some_and(|l| l.trim().is_empty()) {
        new_lines.pop();
    }

    let remaining = new_lines.join("\n").trim().to_string();
    if remaining.is_empty() || remaining == SHEBANG.trim() {
        fs::remove_file(&hook).map_err(|e| CliError::Hook {
            reason: format!("failed to delete hook file: {e}"),
        })?;
    } else {
        let mut out = new_lines.join("\n");
        out.push('\n');
        fs::write(&hook, out).map_err(|e| CliError::Hook {
            reason: format!("failed to write hook file: {e}"),
        })?;
    }

    Ok(true)
}

// ---------------------------------------------------------------------------
// Cron helpers
// ---------------------------------------------------------------------------

/// Return the trailing comment marker for a repo's cron entry.
fn cron_marker(repo: &Path) -> CliResult<String> {
    let abs = repo.canonicalize().map_err(|e| CliError::Hook {
        reason: format!("failed to resolve repo path: {e}"),
    })?;
    Ok(format!("{CRON_MARKER_PREFIX} {}", abs.display()))
}

/// Read the current user crontab. Returns empty string if none exists.
fn read_crontab() -> CliResult<String> {
    let output = Command::new("crontab").arg("-l").output().map_err(|e| CliError::Hook {
        reason: format!("crontab command not found: {e}"),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.to_lowercase().contains("no crontab") {
            return Ok(String::new());
        }
        return Err(CliError::Hook {
            reason: format!("crontab -l failed: {}", stderr.trim()),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Write content to the user's crontab.
fn write_crontab(content: &str) -> CliResult<()> {
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| CliError::Hook {
            reason: format!("crontab command not found: {e}"),
        })?;

    use std::io::Write;
    if let Some(ref mut stdin) = child.stdin {
        stdin.write_all(content.as_bytes()).map_err(|e| CliError::Hook {
            reason: format!("failed to write to crontab stdin: {e}"),
        })?;
    }
    // Drop stdin to signal EOF.
    drop(child.stdin.take());

    let output = child.wait_with_output().map_err(|e| CliError::Hook {
        reason: format!("crontab write failed: {e}"),
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CliError::Hook {
            reason: format!("crontab write failed: {}", stderr.trim()),
        });
    }
    Ok(())
}

/// Generate a crontab line for periodic catch-up ingestion.
pub(crate) fn generate_cron_line(repo: &Path, interval: u32) -> CliResult<String> {
    if !(1..=1440).contains(&interval) {
        return Err(CliError::Hook {
            reason: format!("interval must be between 1 and 1440 minutes, got {interval}"),
        });
    }
    let binary = elastane_binary();
    let abs_repo = repo.canonicalize().map_err(|e| CliError::Hook {
        reason: format!("failed to resolve repo path: {e}"),
    })?;
    let marker = cron_marker(repo)?;
    Ok(format!(
        "*/{interval} * * * * {binary} ingest-commits --catch-up --repo {} {marker}",
        abs_repo.display()
    ))
}

/// Check if a cron entry for this repo exists.
#[allow(dead_code)]
pub(crate) fn is_cron_installed(repo: &Path) -> CliResult<bool> {
    let marker = cron_marker(repo)?;
    let content = read_crontab()?;
    Ok(content.contains(&marker))
}

/// Add a cron entry for periodic catch-up. Returns the cron line added.
///
/// Idempotent: if the marker for this repo is already present, does nothing.
pub(crate) fn install_cron(repo: &Path, interval: u32) -> CliResult<String> {
    let marker = cron_marker(repo)?;
    let content = read_crontab()?;

    if content.contains(&marker) {
        // Already installed — return existing line.
        for line in content.lines() {
            if line.contains(&marker) {
                return Ok(line.to_string());
            }
        }
        return Ok(String::new());
    }

    let cron_line = generate_cron_line(repo, interval)?;
    let mut new_content = content;
    if !new_content.is_empty() && !new_content.ends_with('\n') {
        new_content.push('\n');
    }
    new_content.push_str(&cron_line);
    new_content.push('\n');
    write_crontab(&new_content)?;
    Ok(cron_line)
}

/// Remove the cron entry for this repo. Returns true if an entry was removed.
pub(crate) fn uninstall_cron(repo: &Path) -> CliResult<bool> {
    let marker = cron_marker(repo)?;
    let content = read_crontab()?;

    if !content.contains(&marker) {
        return Ok(false);
    }

    let new_lines: Vec<&str> = content.lines().filter(|l| !l.contains(&marker)).collect();
    let mut new_content = new_lines.join("\n");
    if !new_content.is_empty() {
        new_content.push('\n');
    }
    write_crontab(&new_content)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // These shadow the glob-imported functions so a test sees one result.
    fn install_hook(repo: &Path) -> CliResult<Vec<PathBuf>> {
        let mut done = Vec::new();
        super::install_hook(repo, &mut done)?;
        Ok(done)
    }

    fn uninstall_hook(repo: &Path) -> CliResult<Vec<&'static str>> {
        let mut done = Vec::new();
        super::uninstall_hook(repo, &mut done)?;
        Ok(done)
    }

    fn make_git_repo(tmp: &TempDir) -> PathBuf {
        let repo = tmp.path().to_path_buf();
        let git_dir = repo.join(".git");
        fs::create_dir_all(git_dir.join("hooks")).unwrap();
        repo
    }

    // -- Hook block generation ------------------------------------------------

    #[test]
    fn hook_block_contains_markers() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let block = generate_hook_block(&repo, "post-merge").unwrap();
        assert!(block.contains(&start_marker("post-merge")));
        assert!(block.contains(&end_marker("post-merge")));
        assert!(!block.contains(&start_marker("post-commit")));
    }

    #[test]
    fn hook_block_contains_repo_path() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let block = generate_hook_block(&repo, "post-commit").unwrap();
        let abs = repo.canonicalize().unwrap();
        assert!(block.contains(&abs.display().to_string()));
    }

    #[test]
    fn hook_block_runs_in_background() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let block = generate_hook_block(&repo, "post-commit").unwrap();
        assert!(block.contains("nohup"));
        assert!(block.contains(">/dev/null 2>&1 &"));
    }

    #[test]
    fn hook_block_uses_catch_up() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        for name in HOOK_NAMES {
            let block = generate_hook_block(&repo, name).unwrap();
            assert!(block.contains("--catch-up"));
        }
    }

    // -- Hook installation ----------------------------------------------------

    #[test]
    fn install_creates_both_hooks() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let hooks_dir = repo.join(".git").join("hooks");

        let result = install_hook(&repo).unwrap();
        assert_eq!(
            result,
            vec![hooks_dir.join("post-commit"), hooks_dir.join("post-merge")]
        );

        for name in HOOK_NAMES {
            let hook = hooks_dir.join(name);
            let content = fs::read_to_string(&hook).unwrap();
            assert!(content.starts_with("#!/bin/sh\n"));
            assert!(content.contains(&start_marker(name)));
            assert!(content.contains(&end_marker(name)));
            assert!(content.contains("ingest-commits --catch-up"));

            // Check executable bit.
            let mode = fs::metadata(&hook).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0);
        }
    }

    #[test]
    fn install_adds_missing_post_merge() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let hooks_dir = repo.join(".git").join("hooks");
        let post_commit = hooks_dir.join("post-commit");
        let block = generate_hook_block(&repo, "post-commit").unwrap();
        fs::write(&post_commit, format!("{SHEBANG}\n{block}")).unwrap();
        let before = fs::read_to_string(&post_commit).unwrap();

        install_hook(&repo).unwrap();

        assert_eq!(fs::read_to_string(&post_commit).unwrap(), before);
        let merge = fs::read_to_string(hooks_dir.join("post-merge")).unwrap();
        assert!(merge.contains(&start_marker("post-merge")));
    }

    #[test]
    fn install_appends_to_existing() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let hook = repo.join(".git").join("hooks").join("post-commit");
        fs::write(&hook, "#!/bin/sh\necho 'existing hook'\n").unwrap();
        let mut perms = fs::metadata(&hook).unwrap().permissions();
        perms.set_mode(perms.mode() | 0o755);
        fs::set_permissions(&hook, perms).unwrap();

        install_hook(&repo).unwrap();

        let content = fs::read_to_string(&hook).unwrap();
        assert!(content.contains("echo 'existing hook'"));
        assert!(content.contains(&start_marker("post-commit")));
    }

    #[test]
    fn install_is_idempotent() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);

        install_hook(&repo).unwrap();
        let first: Vec<String> = HOOK_NAMES
            .iter()
            .map(|n| fs::read_to_string(repo.join(".git/hooks").join(n)).unwrap())
            .collect();

        install_hook(&repo).unwrap();
        let second: Vec<String> = HOOK_NAMES
            .iter()
            .map(|n| fs::read_to_string(repo.join(".git/hooks").join(n)).unwrap())
            .collect();

        assert_eq!(first, second);
    }

    #[test]
    fn install_not_a_repo_errors() {
        let tmp = TempDir::new().unwrap();
        let result = install_hook(tmp.path());
        assert!(result.is_err());
    }

    #[test]
    fn install_creates_hooks_dir() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().to_path_buf();
        fs::create_dir(repo.join(".git")).unwrap();
        // No hooks subdirectory.

        let hooks = install_hook(&repo).unwrap();
        assert!(hooks.iter().all(|h| h.exists()));
    }

    #[test]
    fn install_worktree_git_file() {
        let tmp = TempDir::new().unwrap();
        let actual_git = tmp.path().join("actual_git_dir");
        fs::create_dir_all(actual_git.join("hooks")).unwrap();

        let worktree = tmp.path().join("worktree");
        fs::create_dir(&worktree).unwrap();
        fs::write(worktree.join(".git"), format!("gitdir: {}\n", actual_git.display())).unwrap();

        let hooks = install_hook(&worktree).unwrap();
        for (hook, name) in hooks.iter().zip(HOOK_NAMES) {
            let expected = actual_git.join("hooks").join(name).canonicalize().unwrap();
            assert_eq!(hook.canonicalize().unwrap(), expected);
        }
    }

    // -- Hook uninstallation --------------------------------------------------

    #[test]
    fn uninstall_removes_block() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let hook = repo.join(".git/hooks/post-commit");

        // Create with existing content, then install.
        fs::write(&hook, "#!/bin/sh\necho 'before'\n").unwrap();
        install_hook(&repo).unwrap();
        assert!(
            fs::read_to_string(&hook)
                .unwrap()
                .contains(&start_marker("post-commit"))
        );

        let removed = uninstall_hook(&repo).unwrap();

        assert_eq!(removed, vec!["post-commit", "post-merge"]);
        let content = fs::read_to_string(&hook).unwrap();
        assert!(!content.contains(&start_marker("post-commit")));
        assert!(content.contains("echo 'before'"));
        assert!(!repo.join(".git/hooks/post-merge").exists());
    }

    #[test]
    fn uninstall_deletes_empty_files() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        install_hook(&repo).unwrap();

        let removed = uninstall_hook(&repo).unwrap();
        assert_eq!(removed, vec!["post-commit", "post-merge"]);
        for name in HOOK_NAMES {
            assert!(!repo.join(".git/hooks").join(name).exists());
        }
    }

    #[test]
    fn uninstall_keeps_foreign_content_in_post_merge() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let merge = repo.join(".git/hooks/post-merge");
        fs::write(&merge, "#!/bin/sh\necho 'foreign merge hook'\n").unwrap();
        install_hook(&repo).unwrap();

        uninstall_hook(&repo).unwrap();

        let content = fs::read_to_string(&merge).unwrap();
        assert!(content.contains("echo 'foreign merge hook'"));
        assert!(!content.contains("elastane"));
    }

    #[test]
    fn uninstall_removes_only_the_present_hook() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let post_commit = repo.join(".git/hooks/post-commit");
        let block = generate_hook_block(&repo, "post-commit").unwrap();
        fs::write(&post_commit, format!("{SHEBANG}\n{block}")).unwrap();

        let removed = uninstall_hook(&repo).unwrap();
        assert_eq!(removed, vec!["post-commit"]);
        assert!(!post_commit.exists());
    }

    #[test]
    fn uninstall_noop_when_absent() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let hook = repo.join(".git/hooks/post-commit");
        fs::write(&hook, "#!/bin/sh\necho 'other'\n").unwrap();

        let removed = uninstall_hook(&repo).unwrap();
        assert!(removed.is_empty());
        assert!(hook.exists());
    }

    #[test]
    fn uninstall_no_hook_file_noop() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let removed = uninstall_hook(&repo).unwrap();
        assert!(removed.is_empty());
    }

    // -- is_hook_installed ----------------------------------------------------

    #[test]
    fn is_hook_installed_true_when_present() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        install_hook(&repo).unwrap();
        assert!(is_hook_installed(&repo, "post-commit").unwrap());
        assert!(is_hook_installed(&repo, "post-merge").unwrap());
    }

    #[test]
    fn is_hook_installed_false_when_absent() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        assert!(!is_hook_installed(&repo, "post-commit").unwrap());
    }

    // -- Cron line generation -------------------------------------------------

    #[test]
    fn cron_line_default_format() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let line = generate_cron_line(&repo, DEFAULT_CRON_INTERVAL).unwrap();
        assert!(line.starts_with("*/15 * * * * "));
        assert!(line.contains("--catch-up"));
        let abs = repo.canonicalize().unwrap();
        assert!(line.contains(&abs.display().to_string()));
        let marker = cron_marker(&repo).unwrap();
        assert!(line.contains(&marker));
    }

    #[test]
    fn cron_line_custom_interval() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let line = generate_cron_line(&repo, 5).unwrap();
        assert!(line.starts_with("*/5 * * * * "));
    }

    #[test]
    fn cron_line_invalid_interval() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        assert!(generate_cron_line(&repo, 0).is_err());
        assert!(generate_cron_line(&repo, 1441).is_err());
    }

    #[test]
    fn cron_marker_contains_repo_path() {
        let tmp = TempDir::new().unwrap();
        let repo = make_git_repo(&tmp);
        let marker = cron_marker(&repo).unwrap();
        let abs = repo.canonicalize().unwrap();
        assert!(marker.contains(&abs.display().to_string()));
        assert!(marker.starts_with(CRON_MARKER_PREFIX));
    }
}
