//! The source of a commit node, derived from the node's own properties.
//!
//! A doc chunk keeps its source in `_coord_source`. A commit keeps the same fact in `repository`. The layer stack
//! stamps a commit with `_coord_source` after checking that `repository` and `commit_sha` rebuild the commit's ID.
//! Nothing here parses an ID. The ID is compared with a rebuilt one, never read for facts.

use std::collections::HashMap;

use grafeo::Value;

use crate::id_prefix::COMMIT_CANONICAL_ID_PREFIX;
use crate::page_key::{DOC_REPO_MARKER, is_scoped_first_segment, mint_commit_canonical_id};
use crate::registry::is_full_commit_sha;

/// The most bytes a source coordinate may take. A path is bounded by a doc ID, which caps at 2048 bytes.
pub const MAX_COORDINATE_BYTES: usize = 2048;

/// Why a coordinate value is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordinateValueFault {
    /// Empty, padded with whitespace, or holding a control character.
    Malformed,
    /// Longer than [`MAX_COORDINATE_BYTES`].
    TooLong,
}

/// Checks a source coordinate against the value rules: not empty, no surrounding whitespace, no control characters,
/// and at most [`MAX_COORDINATE_BYTES`] bytes.
///
/// Both the client-named coordinates of a doc chunk and the source derived for a commit pass through this check, so a
/// stored coordinate never takes a shape the other would refuse.
pub fn check_coordinate_value(value: &str) -> Result<(), CoordinateValueFault> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(CoordinateValueFault::Malformed);
    }
    if value.len() > MAX_COORDINATE_BYTES {
        return Err(CoordinateValueFault::TooLong);
    }
    Ok(())
}

/// What a commit's `repository` and `commit_sha` rebuild.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuiltCommitId {
    /// The ID the two values mint.
    Id(String),
    /// The two values cannot be minted into an ID. The reason says why.
    Unmintable(String),
}

/// A commit with a full SHA whose `repository` and `commit_sha` do not rebuild its `canonical_id`.
///
/// The write that carries it is refused. The error holds the values as the write stores them. A caller that must not
/// repeat the stored ID, because a redaction rewrote the other values, reads the fields and leaves `canonical_id` out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSourceMismatch {
    pub canonical_id: String,
    pub repository: String,
    pub commit_sha: String,
    pub rebuilt: RebuiltCommitId,
}

impl CommitSourceMismatch {
    /// The refusal, naming the values the commit rebuilds. `canonical_id` names the ID the commit is stored under, or
    /// is `None` to leave it out.
    pub fn describe(&self, canonical_id: Option<&str>) -> String {
        let stored = match canonical_id {
            Some(id) => format!("the commit's `canonical_id` `{id}`"),
            None => "the commit's `canonical_id`".to_owned(),
        };
        match &self.rebuilt {
            RebuiltCommitId::Id(rebuilt) => format!(
                "commit `repository` `{}` and `commit_sha` `{}` rebuild `{rebuilt}`, which is not {stored}. \
                Set `repository` and `commit_sha` to the values the ID was built from",
                self.repository, self.commit_sha
            ),
            RebuiltCommitId::Unmintable(reason) => format!(
                "commit `repository` `{}` and `commit_sha` `{}` rebuild no ID ({reason}), so they cannot match {stored}",
                self.repository, self.commit_sha
            ),
        }
    }
}

impl std::fmt::Display for CommitSourceMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe(Some(&self.canonical_id)))
    }
}

impl std::error::Error for CommitSourceMismatch {}

fn text<'a>(properties: &'a HashMap<String, Value>, key: &str) -> Option<&'a str> {
    match properties.get(key) {
        Some(Value::String(value)) => Some(value),
        _ => None,
    }
}

/// Derives the `_coord_source` a commit node carries, from the node's own properties.
///
/// Only a node whose ID starts with `ingest:commit:` derives anything. The test is on the prefix and reads nothing
/// after it. The node needs a `commit_sha` that is a full SHA, which holds no `:`, so the mint is injective. A node
/// without one gets no source, and so does a node with no `repository`.
///
/// With a full SHA, the ID is rebuilt from `repository` and `commit_sha` with the one commit-ID mint. A rebuilt ID
/// that is not the node's `canonical_id` is a mismatch, and so is a rebuild that fails. On a match, a `repository` that
/// fails the coordinate value rules or starts with a source marker gets no source. Otherwise the source is
/// `@repo/{repository}`.
pub fn derive_commit_source(properties: &HashMap<String, Value>) -> Result<Option<String>, CommitSourceMismatch> {
    let Some(canonical_id) = text(properties, "canonical_id") else {
        return Ok(None);
    };
    if !canonical_id.starts_with(COMMIT_CANONICAL_ID_PREFIX) {
        return Ok(None);
    }
    let Some(commit_sha) = text(properties, "commit_sha").filter(|sha| is_full_commit_sha(sha)) else {
        return Ok(None);
    };
    let Some(repository) = text(properties, "repository") else {
        return Ok(None);
    };

    match mint_commit_canonical_id(repository, commit_sha) {
        Ok(rebuilt) if rebuilt == canonical_id => {}
        Ok(rebuilt) => {
            return Err(CommitSourceMismatch {
                canonical_id: canonical_id.to_owned(),
                repository: repository.to_owned(),
                commit_sha: commit_sha.to_owned(),
                rebuilt: RebuiltCommitId::Id(rebuilt),
            });
        }
        Err(error) => {
            return Err(CommitSourceMismatch {
                canonical_id: canonical_id.to_owned(),
                repository: repository.to_owned(),
                commit_sha: commit_sha.to_owned(),
                rebuilt: RebuiltCommitId::Unmintable(error.reason().to_owned()),
            });
        }
    }

    if check_coordinate_value(repository).is_err() || is_scoped_first_segment(repository) {
        return Ok(None);
    }
    Ok(Some(format!("{DOC_REPO_MARKER}{repository}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    fn commit(canonical_id: &str, repository: Option<&str>, sha: Option<&str>) -> HashMap<String, Value> {
        let mut properties = HashMap::new();
        properties.insert("canonical_id".to_owned(), Value::String(canonical_id.into()));
        if let Some(repository) = repository {
            properties.insert("repository".to_owned(), Value::String(repository.into()));
        }
        if let Some(sha) = sha {
            properties.insert("commit_sha".to_owned(), Value::String(sha.into()));
        }
        properties
    }

    fn id(repository: &str, sha: &str) -> String {
        format!("ingest:commit:{repository}:{sha}")
    }

    #[test]
    fn a_commit_whose_values_rebuild_its_id_derives_the_repo_source() {
        let properties = commit(&id("github.com/org/web", SHA), Some("github.com/org/web"), Some(SHA));
        assert_eq!(
            derive_commit_source(&properties),
            Ok(Some("@repo/github.com/org/web".to_owned()))
        );
    }

    #[test]
    fn only_an_ingest_commit_prefix_derives_anything() {
        let mut properties = commit(&id("a", SHA), Some("a"), Some(SHA));
        properties.insert("canonical_id".to_owned(), Value::String("wiki:page:a".into()));
        assert_eq!(derive_commit_source(&properties), Ok(None));
        properties.remove("canonical_id");
        assert_eq!(derive_commit_source(&properties), Ok(None));
    }

    #[test]
    fn a_missing_or_non_text_value_derives_nothing() {
        assert_eq!(derive_commit_source(&commit(&id("a", SHA), None, Some(SHA))), Ok(None));
        assert_eq!(derive_commit_source(&commit(&id("a", SHA), Some("a"), None)), Ok(None));

        let mut properties = commit(&id("a", SHA), Some("a"), Some(SHA));
        properties.insert("repository".to_owned(), Value::Int64(7));
        assert_eq!(derive_commit_source(&properties), Ok(None));
    }

    #[test]
    fn a_sha_that_is_not_full_derives_nothing_and_is_never_a_mismatch() {
        let upper = SHA.to_uppercase();
        for sha in ["abc1234", upper.as_str(), "b:c"] {
            let properties = commit(&id("a", sha), Some("a"), Some(sha));
            assert_eq!(derive_commit_source(&properties), Ok(None), "{sha}");
        }
    }

    #[test]
    fn a_sha_holding_a_colon_cannot_pass_one_repo_off_as_another() {
        // Repo `a` with SHA `b:c` mints the same text as repo `a:b` with SHA `c`.
        let stored_under = id("a:b", "c");
        let properties = commit(&stored_under, Some("a"), Some("b:c"));
        assert_eq!(derive_commit_source(&properties), Ok(None));
    }

    #[test]
    fn a_full_sha_commit_that_does_not_rebuild_its_id_names_both_values() {
        let properties = commit(&id("github.com/org/web", SHA), Some("github.com/org/api"), Some(SHA));
        let mismatch = derive_commit_source(&properties).unwrap_err();
        assert_eq!(mismatch.rebuilt, RebuiltCommitId::Id(id("github.com/org/api", SHA)));
        let text = mismatch.to_string();
        assert!(text.contains(&id("github.com/org/web", SHA)), "{text}");
        assert!(text.contains(&id("github.com/org/api", SHA)), "{text}");
    }

    #[test]
    fn a_rebuild_over_the_byte_cap_is_a_mismatch() {
        let repository = "x".repeat(MAX_COORDINATE_BYTES);
        let properties = commit(&id(&repository, SHA), Some(&repository), Some(SHA));
        let mismatch = derive_commit_source(&properties).unwrap_err();
        assert!(matches!(mismatch.rebuilt, RebuiltCommitId::Unmintable(_)));
    }

    #[test]
    fn a_repository_that_breaks_the_value_rules_or_starts_with_a_marker_gets_no_source() {
        for repository in [" padded", "tab\there", "", "@repo/x", "@corpus/x"] {
            let properties = commit(&id(repository, SHA), Some(repository), Some(SHA));
            assert_eq!(derive_commit_source(&properties), Ok(None), "{repository:?}");
        }
    }

    #[test]
    fn the_coordinate_value_rules_name_their_fault() {
        assert_eq!(check_coordinate_value("ok"), Ok(()));
        for bad in ["", " x", "x ", "a\nb"] {
            assert_eq!(
                check_coordinate_value(bad),
                Err(CoordinateValueFault::Malformed),
                "{bad:?}"
            );
        }
        let long = "x".repeat(MAX_COORDINATE_BYTES + 1);
        assert_eq!(check_coordinate_value(&long), Err(CoordinateValueFault::TooLong));
    }
}
