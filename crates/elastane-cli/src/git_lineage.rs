//! The git side of a source listing: the lineage a run belongs to, the retained history it tests locally, and the
//! notice for a source that may have been renamed.
//!
//! A server decides which earlier listings protect pages and which paths a listing judges absent. It cannot read the
//! checkout, so the client answers the git questions: which retained revisions are ancestors of HEAD, and which scopes
//! have left HEAD's tree.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

use elastane_protocol::{GitLineageDto, ListingGitFacts, ListingHistoryDto, RouteSourceDto};

use crate::ingest_route::{Head, detect_head};
use crate::{CliResult, git_tree, repo_identity};

/// The lineage of a run, or the reason it has none and so records no listing.
///
/// A shallow clone cannot show which files were in its history, and a detached HEAD names no branch to hold the
/// listing under. Either would put an entry in the protecting set that no later run could relate to.
pub(crate) fn plan_lineage(toplevel: &Path, source: &RouteSourceDto) -> CliResult<Result<GitLineageDto, String>> {
    if git_tree::is_shallow_repository(toplevel)? {
        return Ok(Err(
            "this checkout is a shallow clone, whose history is cut. Fetch the full history with `git \
                        fetch --unshallow`, or set `fetch-depth: 0` on the CI checkout"
                .to_string(),
        ));
    }
    let head = detect_head(toplevel)?;
    let branch = match (source, &head) {
        (RouteSourceDto::Branch { name }, _) => name.clone(),
        (_, Head::Branch(name)) => name.clone(),
        _ => {
            return Ok(Err(
                "HEAD is detached and the run named no branch. Pass `--branch <name>` with the branch the \
                            checkout is for"
                    .to_string(),
            ));
        }
    };
    let tracked = match &head {
        Head::Branch(name) => tracked_remote(toplevel, name),
        Head::Detached => None,
    };
    let remote = remote_url(toplevel, tracked.as_deref().unwrap_or("origin"));
    Ok(Ok(GitLineageDto { remote, branch }))
}

/// The remote a branch tracks, or `None` when it tracks none or tracks the local repository.
fn tracked_remote(toplevel: &Path, branch: &str) -> Option<String> {
    let output = Command::new("git")
        .args(["config", "--get", &format!("branch.{branch}.remote")])
        .current_dir(toplevel)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!name.is_empty() && name != ".").then_some(name)
}

/// The normalized URL of a remote, or an empty string when the checkout has no such remote.
///
/// A URL that does not normalize is a local path or a form with credentials in it, and neither may reach a server,
/// which stores it and returns it to every client. It becomes a one-way hash, so two checkouts of one remote still
/// agree and nothing in the text leaves the machine.
fn remote_url(toplevel: &Path, remote: &str) -> String {
    let Ok(output) = Command::new("git")
        .args(["remote", "get-url", remote])
        .current_dir(toplevel)
        .output()
    else {
        return String::new();
    };
    if !output.status.success() {
        return String::new();
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    repo_identity::normalize_origin_url(&raw).unwrap_or_else(|_| unnormalized_remote(&raw))
}

/// The stand-in for a remote URL that does not normalize: a fixed prefix and the SHA-256 of the text.
fn unnormalized_remote(raw: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(raw.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("unnormalized:{hex}")
}

/// Tests the server's retained revisions against the checkout.
///
/// A revision that is `revision` or one of its ancestors, and present locally, goes in `ancestors`. A scope that has an
/// entry for this lineage, whose root is gone from `revision`'s tree, and whose entry is an ancestor, goes in
/// `closeouts`. A scope that overlaps the run's own is left out, since the run's listing judges it.
pub(crate) fn facts_for(
    toplevel: &Path,
    revision: &str,
    scope: &str,
    lineage: &GitLineageDto,
    history: &ListingHistoryDto,
) -> CliResult<ListingGitFacts> {
    let mut tested: HashMap<&str, bool> = HashMap::new();
    let mut ancestors = BTreeSet::new();
    let mut closeouts = BTreeSet::new();
    for retained in &history.retained {
        let is_ancestor = *tested
            .entry(retained.revision.as_str())
            .or_insert_with(|| git_tree::is_ancestor(toplevel, &retained.revision, revision));
        if !is_ancestor {
            continue;
        }
        ancestors.insert(retained.revision.clone());
        let overlaps =
            elastane_core::scope_covers(scope, &retained.scope) || elastane_core::scope_covers(&retained.scope, scope);
        if retained.lineage.as_ref() == Some(lineage)
            && !overlaps
            && !retained.scope.is_empty()
            && !git_tree::path_in_tree(toplevel, revision, &retained.scope)?
        {
            closeouts.insert(retained.scope.clone());
        }
    }
    Ok(ListingGitFacts {
        lineage: lineage.clone(),
        ancestors: ancestors.into_iter().collect(),
        closeouts: closeouts.into_iter().collect(),
    })
}

/// The git sources the layer holds whose last listed revision `revision` descends from.
///
/// On the first run of a source in a layer, this finds the identity the history was ingested under before. A rename
/// does it, and so does a fork, which shares its upstream's history.
pub(crate) fn earlier_identities(toplevel: &Path, revision: &str, history: &ListingHistoryDto) -> Vec<String> {
    history
        .rename_candidates
        .iter()
        .filter(|candidate| git_tree::is_ancestor(toplevel, &candidate.revision, revision))
        .map(|candidate| candidate.source.clone())
        .collect()
}

/// Tells the user, on stderr, that this history was ingested before under other identities.
///
/// The text never says the other source was renamed, since a fork looks the same, and it never retires anything.
pub(crate) fn announce_earlier_identities(source: &str, earlier: &[String]) {
    for old in earlier {
        eprintln!(
            "note: this history was ingested before as `{old}`, and `{source}` is new in this layer. Nothing was \
             retired, and the pages of `{old}` stay live. If that source was renamed, retire its old pages with \
             `elastane retire source --layer <layer> '{old}'` on the database's host. That retires the commits \
             (`ingest:commit:`) whose stored source is `{old}`, with the pages. A commit with no source key yet needs \
             `elastane db backfill-commit-sources` first. A commit that derives no source needs `elastane retire ids`"
        );
    }
}

#[cfg(test)]
mod tests {
    use elastane_protocol::{RenameCandidateDto, RetainedListingDto};

    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.test")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.test")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    fn repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q", "-b", "main"]);
        dir
    }

    fn commit_file(dir: &Path, path: &str, text: &str) -> String {
        let full = dir.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, text).unwrap();
        git(dir, &["add", "-A"]);
        git(dir, &["commit", "-q", "-m", "c"]);
        git(dir, &["rev-parse", "HEAD"])
    }

    #[test]
    fn the_lineage_is_the_tracked_remote_or_origin_and_the_branch() {
        let dir = repo();
        commit_file(dir.path(), "a.md", "a");
        let source = RouteSourceDto::Branch {
            name: "main".to_string(),
        };
        let none = plan_lineage(dir.path(), &source).unwrap().unwrap();
        assert_eq!(
            none,
            GitLineageDto {
                remote: String::new(),
                branch: "main".to_string()
            }
        );

        git(dir.path(), &["remote", "add", "origin", "git@github.com:Org/Repo.git"]);
        let origin = plan_lineage(dir.path(), &source).unwrap().unwrap();
        assert_eq!(origin.remote, "github.com/Org/Repo");

        git(dir.path(), &["remote", "add", "up", "https://example.test/up/repo.git"]);
        git(dir.path(), &["config", "branch.main.remote", "up"]);
        let tracked = plan_lineage(dir.path(), &source).unwrap().unwrap();
        assert_eq!(
            tracked.remote, "example.test/up/repo",
            "the tracked remote wins over origin"
        );

        // `--branch` names the lineage's branch whatever HEAD is.
        let named = plan_lineage(
            dir.path(),
            &RouteSourceDto::Branch {
                name: "release".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(named.branch, "release");
    }

    #[test]
    fn files_a_sparse_checkout_leaves_out_are_found_and_an_empty_index_is_noticed() {
        let dir = repo();
        commit_file(dir.path(), "docs/a.md", "a");
        commit_file(dir.path(), "src/b.md", "b");
        assert!(!git_tree::index_is_empty(dir.path()).unwrap());
        assert!(git_tree::skip_worktree_markdown(dir.path(), "").unwrap().is_empty());

        git(dir.path(), &["sparse-checkout", "set", "docs"]);
        assert!(!dir.path().join("src/b.md").exists(), "the sparse checkout removed it");
        assert_eq!(git_tree::skip_worktree_markdown(dir.path(), "").unwrap(), ["src/b.md"]);
        assert_eq!(
            git_tree::skip_worktree_markdown(dir.path(), "src").unwrap(),
            ["src/b.md"]
        );
        assert!(
            git_tree::skip_worktree_markdown(dir.path(), "docs").unwrap().is_empty(),
            "docs/a.md is checked out"
        );

        let bare = tempfile::tempdir().unwrap();
        let url = format!("file://{}", dir.path().display());
        git(bare.path(), &["clone", "-q", "--no-checkout", &url, "."]);
        assert!(git_tree::index_is_empty(bare.path()).unwrap());
    }

    #[test]
    fn a_remote_that_does_not_normalize_sends_only_a_hash() {
        let dir = repo();
        commit_file(dir.path(), "a.md", "a");
        let local_path = "/Users/bob/work/secret-repo";
        git(dir.path(), &["remote", "add", "origin", local_path]);
        let source = RouteSourceDto::Branch {
            name: "main".to_string(),
        };
        let lineage = plan_lineage(dir.path(), &source).unwrap().unwrap();
        assert!(lineage.remote.starts_with("unnormalized:"), "{}", lineage.remote);
        assert!(
            !lineage.remote.contains("bob") && !lineage.remote.contains('/'),
            "{}",
            lineage.remote
        );
        let again = plan_lineage(dir.path(), &source).unwrap().unwrap();
        assert_eq!(lineage, again, "two checkouts of one remote agree");

        git(
            dir.path(),
            &["remote", "set-url", "origin", "/Users/bob/work/other-repo"],
        );
        let other = plan_lineage(dir.path(), &source).unwrap().unwrap();
        assert_ne!(other.remote, lineage.remote);
    }

    #[test]
    fn a_detached_head_without_a_branch_has_no_lineage_and_the_reason_names_the_flag() {
        let dir = repo();
        let sha = commit_file(dir.path(), "a.md", "a");
        git(dir.path(), &["checkout", "-q", "--detach", &sha]);
        let reason = plan_lineage(dir.path(), &RouteSourceDto::Detached)
            .unwrap()
            .unwrap_err();
        assert!(reason.contains("--branch"), "{reason}");
        let named = plan_lineage(
            dir.path(),
            &RouteSourceDto::Branch {
                name: "main".to_string(),
            },
        )
        .unwrap();
        assert!(named.is_ok(), "a detached HEAD with `--branch` has a lineage");
    }

    #[test]
    fn a_shallow_clone_has_no_lineage_and_the_reason_names_the_fix() {
        let source = repo();
        commit_file(source.path(), "a.md", "a");
        commit_file(source.path(), "b.md", "b");
        let clone = tempfile::tempdir().unwrap();
        let url = format!("file://{}", source.path().display());
        git(clone.path(), &["clone", "-q", "--depth", "1", &url, "."]);
        let reason = plan_lineage(
            clone.path(),
            &RouteSourceDto::Branch {
                name: "main".to_string(),
            },
        )
        .unwrap()
        .unwrap_err();
        assert!(reason.contains("git fetch --unshallow"), "{reason}");
    }

    #[test]
    fn retained_revisions_are_tested_for_ancestry_and_a_vanished_scope_is_closed_out() {
        let dir = repo();
        let c1 = commit_file(dir.path(), "docs/a.md", "a");
        let c2 = commit_file(dir.path(), "src/b.md", "b");
        git(dir.path(), &["mv", "docs", "documentation"]);
        git(dir.path(), &["commit", "-q", "-m", "rename"]);
        let c3 = git(dir.path(), &["rev-parse", "HEAD"]);
        let lineage = GitLineageDto {
            remote: "r".to_string(),
            branch: "main".to_string(),
        };
        let retained = |scope: &str, revision: &str, lineage: Option<&GitLineageDto>| RetainedListingDto {
            scope: scope.to_string(),
            revision: revision.to_string(),
            lineage: lineage.cloned(),
        };
        let history = ListingHistoryDto {
            retained: vec![
                retained("docs", &c1, Some(&lineage)),
                retained("src", &c2, Some(&lineage)),
                retained("docs", &"f".repeat(40), Some(&lineage)),
                retained(
                    "old",
                    &c1,
                    Some(&GitLineageDto {
                        remote: "r".to_string(),
                        branch: "other".to_string(),
                    }),
                ),
            ],
            rename_candidates: Vec::new(),
        };
        // The run lists `documentation`. `docs` is gone from the tree, `src` is not, and the unknown revision is not
        // an ancestor. `old` belongs to another lineage.
        let facts = facts_for(dir.path(), &c3, "documentation", &lineage, &history).unwrap();
        assert_eq!(facts.ancestors, {
            let mut expected = vec![c1.clone(), c2.clone()];
            expected.sort();
            expected
        });
        assert_eq!(facts.closeouts, ["docs"]);
    }

    #[test]
    fn a_first_run_finds_the_identities_whose_last_revision_is_in_its_history() {
        let dir = repo();
        let c1 = commit_file(dir.path(), "a.md", "a");
        let c2 = commit_file(dir.path(), "b.md", "b");
        let history = ListingHistoryDto {
            retained: Vec::new(),
            rename_candidates: vec![
                RenameCandidateDto {
                    source: "@repo/old".to_string(),
                    revision: c1,
                },
                RenameCandidateDto {
                    source: "@repo/unrelated".to_string(),
                    revision: "e".repeat(40),
                },
            ],
        };
        assert_eq!(earlier_identities(dir.path(), &c2, &history), ["@repo/old"]);
    }

    #[test]
    fn a_revision_that_reads_as_an_option_is_never_an_ancestor() {
        let dir = repo();
        let c1 = commit_file(dir.path(), "a.md", "a");
        assert!(git_tree::is_ancestor(dir.path(), &c1, &c1));
        assert!(!git_tree::is_ancestor(dir.path(), "--upload-pack=touch /tmp/x", &c1));
        assert!(
            !git_tree::is_ancestor(dir.path(), "HEAD", &c1),
            "only a full SHA counts"
        );
    }
}
