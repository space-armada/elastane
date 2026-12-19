//! Reads of a git work tree's committed state.
//!
//! A run that writes to a shared layer must not write what is only in the working tree. This module lists the
//! markdown files of one commit, reads their blobs, and finds the files the commit does not hold. Every read names
//! the commit by SHA, so a commit that lands mid-run cannot mix two trees.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::Serialize;

use crate::{CliError, CliResult};

fn git_error(reason: impl Into<String>) -> CliError {
    CliError::GitCommand { reason: reason.into() }
}

/// Run a git command in the given repo and return stdout as bytes.
pub(crate) fn run_git_bytes(repo_path: &Path, args: &[&str]) -> CliResult<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo_path)
        .output()
        .map_err(|e| git_error(format!("failed to run git: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(git_error(format!(
            "git {} failed (exit {}): {}",
            args.join(" "),
            output.status.code().unwrap_or(-1),
            stderr.trim()
        )));
    }
    Ok(output.stdout)
}

/// Run a git command in the given repo and return stdout.
pub(crate) fn run_git(repo_path: &Path, args: &[&str]) -> CliResult<String> {
    String::from_utf8(run_git_bytes(repo_path, args)?).map_err(|e| git_error(format!("non-UTF-8 git output: {e}")))
}

/// The commit `HEAD` names, or `None` on a branch with no commits yet.
pub(crate) fn resolve_head_commit(repo_path: &Path) -> CliResult<Option<String>> {
    // With `--quiet`, git exits 1 without a message when the name does not resolve to a commit. Any other failure is
    // a real one.
    let output = Command::new("git")
        .args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .current_dir(repo_path)
        .output()
        .map_err(|e| git_error(format!("failed to run git: {e}")))?;
    if output.status.success() {
        let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Ok((!sha.is_empty()).then_some(sha));
    }
    if output.status.code() == Some(1) {
        return Ok(None);
    }
    Err(git_error(format!(
        "git rev-parse HEAD failed (exit {}): {}",
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Whether the checkout is a shallow clone, whose history is cut at a boundary.
pub(crate) fn is_shallow_repository(repo_path: &Path) -> CliResult<bool> {
    Ok(run_git(repo_path, &["rev-parse", "--is-shallow-repository"])?.trim() == "true")
}

/// Whether `ancestor` is `descendant` or one of its ancestors, by `git merge-base --is-ancestor`.
///
/// A commit this checkout does not hold counts as not an ancestor, whatever the reason git gives. That fails toward a
/// missed deletion: a listing whose ancestry cannot be shown judges nothing.
pub(crate) fn is_ancestor(repo_path: &Path, ancestor: &str, descendant: &str) -> bool {
    // Both come from a server's answer or a stored record, so neither may read as an option.
    if !elastane_core::is_full_commit_sha(ancestor) || !elastane_core::is_full_commit_sha(descendant) {
        return false;
    }
    Command::new("git")
        .args(["merge-base", "--is-ancestor", "--end-of-options", ancestor, descendant])
        .current_dir(repo_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether the tree of `commit` holds `path`, a file or a directory. The empty path is the root, which it always holds.
pub(crate) fn path_in_tree(repo_path: &Path, commit: &str, path: &str) -> CliResult<bool> {
    if path.is_empty() {
        return Ok(true);
    }
    let output = run_git_bytes(repo_path, &["--literal-pathspecs", "ls-tree", "-z", commit, "--", path])?;
    Ok(!output.is_empty())
}

/// Whether the index holds nothing. A checkout made with `--no-checkout` has no index until something is checked out,
/// and every file git tracks is then missing from the working tree.
pub(crate) fn index_is_empty(repo_path: &Path) -> CliResult<bool> {
    Ok(run_git_bytes(repo_path, &["ls-files", "-z"])?.is_empty())
}

/// The markdown files under `dir_rel` that git tracks but leaves out of the working tree on purpose.
///
/// A sparse checkout, and any other file marked skip-worktree, keeps a tracked file out of the working tree. Its
/// absence from a walk is no deletion. Paths are relative to `repo_path`.
pub(crate) fn skip_worktree_markdown(repo_path: &Path, dir_rel: &str) -> CliResult<Vec<String>> {
    let mut args = vec!["--literal-pathspecs", "ls-files", "-v", "-z"];
    if !dir_rel.is_empty() {
        args.push("--");
        args.push(dir_rel);
    }
    let output = run_git_bytes(repo_path, &args)?;
    let mut paths = Vec::new();
    for record in output.split(|b| *b == 0) {
        // `-v` puts a status letter and a space before the path. `S` and `s` mark skip-worktree.
        let Some((tag, path)) = record.split_first() else {
            continue;
        };
        if !matches!(tag, b'S' | b's') {
            continue;
        }
        let Ok(path) = std::str::from_utf8(path.strip_prefix(b" ").unwrap_or(path)) else {
            continue;
        };
        if path.ends_with(".md") {
            paths.push(path.to_string());
        }
    }
    Ok(paths)
}

/// A markdown blob in a commit's tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeEntry {
    /// The path relative to the listed directory, with `/` separators.
    pub path: String,
    pub oid: String,
}

/// The markdown blobs under `dir_rel` in the tree of `commit`.
///
/// `repo_path` is the work tree's toplevel, and `dir_rel` is the directory relative to it. It is empty for the
/// toplevel itself. Symlinks and gitlinks are left out. A symlink blob holds the link's target text, and a gitlink is
/// a submodule's commit.
pub(crate) fn list_markdown(repo_path: &Path, commit: &str, dir_rel: &str) -> CliResult<Vec<TreeEntry>> {
    let mut args = vec!["--literal-pathspecs", "ls-tree", "-r", "-z", commit];
    if !dir_rel.is_empty() {
        args.push("--");
        args.push(dir_rel);
    }
    let output = run_git_bytes(repo_path, &args)?;
    Ok(parse_ls_tree(&output, dir_rel))
}

fn under_dir<'a>(path: &'a str, dir_rel: &str) -> Option<&'a str> {
    if dir_rel.is_empty() {
        return Some(path);
    }
    path.strip_prefix(dir_rel)?.strip_prefix('/')
}

/// Parses `git ls-tree -r -z` output into the markdown blobs under `dir_rel`.
///
/// A path that is not UTF-8 is left out, since a document ID is built from the path text.
fn parse_ls_tree(output: &[u8], dir_rel: &str) -> Vec<TreeEntry> {
    let mut entries = Vec::new();
    for record in output.split(|b| *b == 0) {
        let Some(tab) = record.iter().position(|b| *b == b'\t') else {
            continue;
        };
        let (meta, path) = (&record[..tab], &record[tab + 1..]);
        let Ok(meta) = std::str::from_utf8(meta) else {
            continue;
        };
        let mut fields = meta.split(' ');
        let (Some(mode), Some(kind), Some(oid)) = (fields.next(), fields.next(), fields.next()) else {
            continue;
        };
        if kind != "blob" || mode == "120000" || mode == "160000" {
            continue;
        }
        let Ok(path) = std::str::from_utf8(path) else {
            continue;
        };
        if !path.ends_with(".md") {
            continue;
        }
        let Some(relative) = under_dir(path, dir_rel) else {
            continue;
        };
        entries.push(TreeEntry {
            path: relative.to_string(),
            oid: oid.to_string(),
        });
    }
    entries
}

/// Reads blobs by object ID with one `git cat-file --batch` process. The result follows the order of `oids`.
pub(crate) fn read_blobs(repo_path: &Path, oids: &[String]) -> CliResult<Vec<Vec<u8>>> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = Command::new("git")
        .args(["cat-file", "--batch"])
        .current_dir(repo_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| git_error(format!("failed to run git: {e}")))?;
    let mut stdin = child.stdin.take().expect("stdin was piped");
    let input: String = oids.iter().map(|oid| format!("{oid}\n")).collect();
    // A writer thread keeps a long list from filling git's output pipe while this side still writes.
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child
        .wait_with_output()
        .map_err(|e| git_error(format!("git cat-file --batch failed: {e}")))?;
    // Git's exit status comes first. A git that exited early also breaks the pipe the writer holds, and git's stderr
    // says why.
    if !output.status.success() {
        return Err(git_error(format!(
            "git cat-file --batch failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    writer
        .join()
        .map_err(|_| git_error("git cat-file input thread panicked".to_string()))?
        .map_err(|e| git_error(format!("failed to write to git cat-file: {e}")))?;
    parse_batch(&output.stdout, oids)
}

/// Splits `git cat-file --batch` output. Each object is `<oid> <type> <size>\n<content>\n`.
fn parse_batch(output: &[u8], oids: &[String]) -> CliResult<Vec<Vec<u8>>> {
    let malformed = |oid: &str| git_error(format!("git cat-file --batch gave unexpected output for {oid}"));
    let mut blobs = Vec::with_capacity(oids.len());
    let mut pos = 0usize;
    for oid in oids {
        let rest = output.get(pos..).ok_or_else(|| malformed(oid))?;
        let newline = rest.iter().position(|b| *b == b'\n').ok_or_else(|| malformed(oid))?;
        let header = std::str::from_utf8(&rest[..newline]).map_err(|_| malformed(oid))?;
        let mut fields = header.split(' ');
        let (_, kind) = (fields.next(), fields.next());
        if kind == Some("missing") {
            return Err(git_error(format!("object {oid} is not in the repository")));
        }
        if kind != Some("blob") {
            return Err(malformed(oid));
        }
        let size: usize = fields
            .next()
            .and_then(|size| size.parse().ok())
            .ok_or_else(|| malformed(oid))?;
        let start = pos + newline + 1;
        let content = output.get(start..start + size).ok_or_else(|| malformed(oid))?;
        blobs.push(content.to_vec());
        // The content is followed by one newline.
        pos = start + size + 1;
    }
    Ok(blobs)
}

/// A markdown file under the directory that the commit does not hold as it is in the working tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UncommittedFile {
    /// The path relative to the directory, with `/` separators.
    pub path: String,
    pub reason: &'static str,
}

/// The modified and untracked markdown files under `dir_rel`.
///
/// Ignored files are not listed. A deleted file is not listed either, since the commit still holds it and the run
/// reads it from there.
pub(crate) fn uncommitted_markdown(repo_path: &Path, dir_rel: &str) -> CliResult<Vec<UncommittedFile>> {
    let output = run_git_bytes(
        repo_path,
        &[
            "--literal-pathspecs",
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=all",
            "--",
            if dir_rel.is_empty() { "." } else { dir_rel },
        ],
    )?;
    Ok(parse_status(&output, dir_rel))
}

/// Parses `git status --porcelain -z`, whose records are `XY path`.
///
/// A rename or copy is followed by one more record, the original path.
fn parse_status(output: &[u8], dir_rel: &str) -> Vec<UncommittedFile> {
    let mut files = Vec::new();
    let mut records = output.split(|b| *b == 0).filter(|record| !record.is_empty());
    while let Some(record) = records.next() {
        if record.len() < 4 {
            continue;
        }
        let (x, y) = (record[0], record[1]);
        if x == b'R' || x == b'C' || y == b'R' || y == b'C' {
            records.next();
        }
        if x == b'D' || y == b'D' {
            continue;
        }
        let Ok(path) = std::str::from_utf8(&record[3..]) else {
            continue;
        };
        if !path.ends_with(".md") {
            continue;
        }
        let Some(relative) = under_dir(path, dir_rel) else {
            continue;
        };
        let reason = match (x, y) {
            (b'?', b'?') => "untracked",
            (b'U', _) | (_, b'U') => "unmerged",
            (b'A', _) => "added but not committed",
            (b'R' | b'C', _) => "renamed but not committed",
            _ => "modified since the commit",
        };
        files.push(UncommittedFile {
            path: relative.to_string(),
            reason,
        });
    }
    files
}

#[cfg(test)]
mod tests {
    use std::fs;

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

    fn ls_tree_record(mode: &str, kind: &str, oid: &str, path: &[u8]) -> Vec<u8> {
        let mut record = format!("{mode} {kind} {oid}\t").into_bytes();
        record.extend_from_slice(path);
        record.push(0);
        record
    }

    #[test]
    fn the_tree_listing_keeps_markdown_blobs_under_the_directory() {
        let mut output = Vec::new();
        output.extend(ls_tree_record("100644", "blob", "a1", b"docs/a.md"));
        output.extend(ls_tree_record("100755", "blob", "a2", b"docs/deep/er/b.md"));
        output.extend(ls_tree_record("100644", "blob", "a3", b"docs/readme.txt"));
        output.extend(ls_tree_record("100644", "blob", "a4", b"other/c.md"));
        output.extend(ls_tree_record("100644", "blob", "a5", b"docs-extra/d.md"));
        let entries = parse_ls_tree(&output, "docs");
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["a.md", "deep/er/b.md"]);
        assert_eq!(entries[0].oid, "a1");
    }

    #[test]
    fn the_tree_listing_skips_symlinks_and_gitlinks() {
        let mut output = Vec::new();
        output.extend(ls_tree_record("120000", "blob", "b1", b"docs/link.md"));
        output.extend(ls_tree_record("160000", "commit", "b2", b"docs/sub.md"));
        output.extend(ls_tree_record("100644", "blob", "b3", b"docs/real.md"));
        let entries = parse_ls_tree(&output, "docs");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "real.md");
    }

    #[test]
    fn the_tree_listing_of_the_toplevel_takes_every_markdown_blob() {
        let mut output = Vec::new();
        output.extend(ls_tree_record("100644", "blob", "c1", b"README.md"));
        output.extend(ls_tree_record("100644", "blob", "c2", b"docs/a.md"));
        let entries = parse_ls_tree(&output, "");
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["README.md", "docs/a.md"]);
    }

    #[test]
    fn the_tree_listing_skips_a_path_that_is_not_utf8() {
        let mut output = Vec::new();
        output.extend(ls_tree_record("100644", "blob", "d1", b"docs/\xff.md"));
        output.extend(ls_tree_record("100644", "blob", "d2", b"docs/ok.md"));
        let entries = parse_ls_tree(&output, "docs");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "ok.md");
    }

    #[test]
    fn the_status_listing_names_each_reason_and_skips_what_the_commit_holds() {
        let mut output = Vec::new();
        for record in [
            " M docs/edited.md",
            "?? docs/new.md",
            "A  docs/staged.md",
            "R  docs/renamed.md",
            "docs/was.md",
            " D docs/gone.md",
            " M docs/notes.txt",
            " M elsewhere/x.md",
            "UU docs/conflict.md",
        ] {
            output.extend_from_slice(record.as_bytes());
            output.push(0);
        }
        let files = parse_status(&output, "docs");
        let listed: Vec<(&str, &str)> = files.iter().map(|f| (f.path.as_str(), f.reason)).collect();
        assert_eq!(
            listed,
            [
                ("edited.md", "modified since the commit"),
                ("new.md", "untracked"),
                ("staged.md", "added but not committed"),
                ("renamed.md", "renamed but not committed"),
                ("conflict.md", "unmerged"),
            ]
        );
    }

    #[test]
    fn head_is_none_before_the_first_commit() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "--quiet", "--initial-branch=main"]);
        assert_eq!(resolve_head_commit(dir.path()).unwrap(), None);
        fs::write(dir.path().join("a.md"), "a").unwrap();
        git(dir.path(), &["add", "a.md"]);
        git(dir.path(), &["commit", "--quiet", "-m", "first"]);
        let sha = resolve_head_commit(dir.path()).unwrap().unwrap();
        assert_eq!(sha.len(), 40);
    }

    #[test]
    fn blobs_come_back_in_request_order_from_the_commit() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "--quiet", "--initial-branch=main"]);
        fs::create_dir(dir.path().join("docs")).unwrap();
        fs::write(dir.path().join("docs/a.md"), "committed a\n").unwrap();
        fs::write(dir.path().join("docs/b.md"), "").unwrap();
        std::os::unix::fs::symlink("a.md", dir.path().join("docs/link.md")).unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "--quiet", "-m", "docs"]);
        // A working-tree edit and a new file must not show in the commit's listing.
        fs::write(dir.path().join("docs/a.md"), "dirty a\n").unwrap();
        fs::write(dir.path().join("docs/new.md"), "new\n").unwrap();

        let sha = resolve_head_commit(dir.path()).unwrap().unwrap();
        let entries = list_markdown(dir.path(), &sha, "docs").unwrap();
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["a.md", "b.md"]);

        let oids: Vec<String> = entries.iter().map(|e| e.oid.clone()).collect();
        let blobs = read_blobs(dir.path(), &oids).unwrap();
        assert_eq!(blobs, vec![b"committed a\n".to_vec(), Vec::new()]);

        let skipped = uncommitted_markdown(dir.path(), "docs").unwrap();
        let listed: Vec<(&str, &str)> = skipped.iter().map(|f| (f.path.as_str(), f.reason)).collect();
        assert_eq!(listed, [("a.md", "modified since the commit"), ("new.md", "untracked")]);
    }

    #[test]
    fn a_missing_object_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "--quiet", "--initial-branch=main"]);
        let missing = "0123456789012345678901234567890123456789".to_string();
        assert!(read_blobs(dir.path(), &[missing]).is_err());
    }
}
