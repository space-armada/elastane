use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use elastane_core::{PathLanguageContext, ProjectActivationConfig};

use crate::{CliError, CliResult};

#[derive(Debug, Default, Deserialize)]
struct ProjectConfigFile {
    #[serde(default)]
    defaults: DefaultsSection,
    #[serde(default)]
    project: ProjectSection,
    #[serde(default)]
    ingest: IngestSection,
    #[serde(default)]
    connector: ConnectorSection,
}

#[derive(Debug, Default, Deserialize)]
struct DefaultsSection {
    instance: Option<String>,
    credential_command: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct IngestSection {
    source_system: Option<String>,
    default_branch: Option<String>,
    /// The `[ingest.target]` table: the selectors that choose the layer inside a shared tier. Read as selector values
    /// so a list gets a clear error instead of a parse failure.
    #[serde(default)]
    target: BTreeMap<String, SelectorValue>,
}

/// The `[connector]` section: how a connector run reaches its source system. All
/// fields are optional here; CLI flags override them and required-at-runtime
/// fields are validated at the point a connector consumes them.
#[derive(Debug, Default, Deserialize)]
struct ConnectorSection {
    source_base_url: Option<String>,
    source_collection: Option<String>,
    instance: Option<String>,
    credential_env: Option<String>,
    email: Option<String>,
}

/// The `[connector]` values parsed from `.elastane.toml`, before CLI overrides
/// and defaults are layered on (see `connector_config`).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ConnectorFileConfig {
    pub source_base_url: Option<String>,
    pub source_collection: Option<String>,
    pub instance: Option<String>,
    pub credential_env: Option<String>,
    /// Non-secret account identity a credentialed connector pairs with its token
    /// (e.g. the Atlassian account email for basic auth). The email is config, not
    /// a secret; the token still lives only in the environment or OS keychain.
    pub email: Option<String>,
}

/// Load the `[connector]` section from `.elastane.toml`. Returns all-`None` when
/// the section is absent, so the caller layers CLI overrides and defaults on top.
pub(crate) fn load_connector_config(path: &Path) -> CliResult<ConnectorFileConfig> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    Ok(ConnectorFileConfig {
        source_base_url: raw.connector.source_base_url,
        source_collection: raw.connector.source_collection,
        instance: raw.connector.instance,
        credential_env: raw.connector.credential_env,
        email: raw.connector.email,
    })
}

#[derive(Debug, Default, Deserialize)]
struct ProjectSection {
    default_languages: Option<Vec<String>>,
    #[serde(default)]
    selectors: std::collections::HashMap<String, SelectorValue>,
    #[serde(default)]
    contexts: Vec<ProjectContextFile>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SelectorValue {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct ProjectContextFile {
    path: String,
    language: Option<String>,
    languages: Option<Vec<String>>,
}

pub(crate) fn load_project_defaults(path: &Path) -> CliResult<Option<String>> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    Ok(raw.defaults.instance)
}

/// Load the `[defaults].credential_command` value from `.elastane.toml`, if present.
///
/// The command line names how `elastane connect` mints a bearer token; it is
/// configuration, not a secret, so it travels with the project config alongside
/// `instance`.
pub(crate) fn load_credential_command(path: &Path) -> CliResult<Option<String>> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    Ok(raw.defaults.credential_command)
}

/// Load the `[ingest].source_system` value from `.elastane.toml`, if present.
///
/// `source_system` is the corpus-wide origin tag and a keying field of the
/// page-ID identity form, so it is resolved from per-directory config (kept
/// stable across runs) rather than per-file frontmatter.
pub(crate) fn load_ingest_source_system(path: &Path) -> CliResult<Option<String>> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    Ok(raw.ingest.source_system)
}

/// Load the `[ingest].default_branch` value from `.elastane.toml`, if present.
///
/// An ingest run sends it with its routing input. The default-branch routing token matches a branch named like it. An
/// empty value counts as absent, so the run fails loudly when it reaches that token.
pub(crate) fn load_ingest_default_branch(path: &Path) -> CliResult<Option<String>> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    Ok(raw.ingest.default_branch.filter(|value| !value.trim().is_empty()))
}

/// Load the `[ingest.target]` table from `.elastane.toml`: one value per selector key.
///
/// A repo that requests several values for a key, such as `project = ["api", "shared-lib"]`, names the one its writes
/// belong to here. The table must be a subset of the requested selectors, and the server and a local run check that.
/// This loader refuses what no layer match can use: a key that never counts for routing (`user`, `language`), a list,
/// and an empty value.
pub(crate) fn load_ingest_target(path: &Path) -> CliResult<BTreeMap<String, String>> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let invalid = |reason: String| CliError::Validation {
        reason: format!("`[ingest.target]` in {}: {reason}", path.display()),
    };
    let mut target = BTreeMap::new();
    for (key, value) in raw.ingest.target {
        if elastane_core::ROUTING_EXCLUDED_SELECTOR_KEYS.contains(&key.as_str()) {
            return Err(invalid(format!(
                "`{key}` never counts for routing. Remove it. Keys that never count: {}",
                elastane_core::ROUTING_EXCLUDED_SELECTOR_KEYS.join(", ")
            )));
        }
        match value {
            SelectorValue::Single(value) if !value.trim().is_empty() => {
                target.insert(key, value);
            }
            SelectorValue::Single(_) => return Err(invalid(format!("`{key}` is empty. Name one value"))),
            SelectorValue::Multiple(_) => {
                return Err(invalid(format!(
                    "`{key}` is a list. Name one value, since the target picks one layer"
                )));
            }
        }
    }
    Ok(target)
}

/// Find the nearest `.elastane.toml` at or above `start`.
///
/// The walk stops at `ceiling` when one is given. A git source passes its toplevel, so a file above the repo never
/// applies. With no ceiling the walk reaches the filesystem root. A `start` outside the ceiling checks only itself.
pub(crate) fn find_nearest_config(start: &Path, ceiling: Option<&Path>) -> Option<PathBuf> {
    for dir in start.ancestors() {
        let candidate = dir.join(".elastane.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        let at_limit = ceiling.is_some_and(|ceiling| dir == ceiling || !start.starts_with(ceiling));
        if at_limit {
            break;
        }
    }
    None
}

/// Where a corpus's root lies, as far as the `.elastane.toml` files say.
///
/// The root is the directory whose file names the corpus. Source-relative paths are measured from it, so a root that
/// moves with `--directory` would give one file two paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CorpusRoot {
    /// The ingested directory's own file sets the corpus name, and no file above it does.
    Directory,
    /// The ingested directory's own file sets no corpus name, so the name came from the command line alone.
    Unnamed,
    /// A file above the ingested directory also sets a corpus name, so the corpus has two candidate roots.
    Nested { ancestor: PathBuf },
    /// A file above the ingested directory cannot be read or parsed, so whether it names a corpus is unknown.
    Unreadable { ancestor: PathBuf },
}

impl CorpusRoot {
    /// Why the corpus has no fixed root, or `None` when it has one.
    pub(crate) fn unrooted_reason(&self) -> Option<String> {
        match self {
            Self::Directory => None,
            Self::Unnamed => Some(
                "its name comes from the command line alone, so its root would move with `--directory`. Set \
                 `source_system` under `[ingest]` in the directory's `.elastane.toml`"
                    .to_string(),
            ),
            Self::Nested { ancestor } => Some(format!(
                "`{}` also sets a corpus name, so its root is ambiguous. Keep the name in one `.elastane.toml`",
                ancestor.display()
            )),
            Self::Unreadable { ancestor } => Some(format!(
                "`{}` could not be read, so it may name a corpus too. Fix or remove that file",
                ancestor.display()
            )),
        }
    }
}

/// Whether the file at `path` sets `[ingest].source_system`. The directory's own file that cannot be read or parsed
/// sets none here, since the name then comes from elsewhere and the real load reports the error.
fn sets_source_system(path: &Path) -> bool {
    load_ingest_source_system(path)
        .ok()
        .flatten()
        .is_some_and(|name| !name.trim().is_empty())
}

/// Finds the root of the corpus at `directory`: the nearest `.elastane.toml` at or above it that sets the corpus name.
///
/// This walk serves source coordinates and deletion listings only. Other config resolution is unchanged, and outside git
/// the corpus name still comes from the directory's own file. The walk starts only when that file sets a name, since a
/// name from the command line has no file to root it. It then looks for a second file above that sets a name too. It
/// reads `[ingest].source_system` of each file and nothing else, and never chooses the instance or the selectors. A
/// file above that cannot be read or parsed leaves the root unknown, so the corpus is unrooted rather than guessed.
pub(crate) fn find_corpus_root(directory: &Path) -> CorpusRoot {
    if !sets_source_system(&directory.join(".elastane.toml")) {
        return CorpusRoot::Unnamed;
    }
    for dir in directory.ancestors().skip(1) {
        let candidate = dir.join(".elastane.toml");
        if !candidate.is_file() {
            continue;
        }
        match load_ingest_source_system(&candidate) {
            Ok(Some(name)) if !name.trim().is_empty() => return CorpusRoot::Nested { ancestor: candidate },
            Ok(_) => {}
            Err(_) => return CorpusRoot::Unreadable { ancestor: candidate },
        }
    }
    CorpusRoot::Directory
}

#[allow(dead_code)]
pub(crate) fn load_project_activation_config(path: &Path) -> CliResult<ProjectActivationConfig> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let mut contexts = Vec::with_capacity(raw.project.contexts.len());
    for context in raw.project.contexts {
        let languages = match (context.language, context.languages) {
            (Some(language), None) => vec![language],
            (None, Some(languages)) => languages,
            (Some(_), Some(_)) => {
                return Err(CliError::Validation {
                    reason: format!(
                        "path context `{}` must not set both `language` and `languages`",
                        context.path
                    ),
                });
            }
            (None, None) => {
                return Err(CliError::Validation {
                    reason: format!(
                        "path context `{}` must set either `language` or `languages`",
                        context.path
                    ),
                });
            }
        };

        contexts.push(PathLanguageContext {
            path_prefix: context.path,
            languages,
        });
    }

    let config = ProjectActivationConfig {
        default_languages: raw.project.default_languages,
        contexts,
    };
    config.validate()?;
    Ok(config)
}

pub(crate) fn load_full_project_config(
    path: &Path,
) -> CliResult<(BTreeMap<String, BTreeSet<String>>, ProjectActivationConfig)> {
    let text = fs::read_to_string(path).map_err(|e| CliError::ConfigRead {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let raw: ProjectConfigFile = toml::from_str(&text).map_err(|e| CliError::ConfigParse {
        path: path.display().to_string(),
        reason: e.to_string(),
    })?;

    let selectors: BTreeMap<String, BTreeSet<String>> = raw
        .project
        .selectors
        .into_iter()
        .map(|(k, v)| {
            let values = match v {
                SelectorValue::Single(s) => BTreeSet::from([s]),
                SelectorValue::Multiple(vs) => vs.into_iter().collect(),
            };
            (k, values)
        })
        .collect();

    let mut contexts = Vec::with_capacity(raw.project.contexts.len());
    for context in raw.project.contexts {
        let languages = match (context.language, context.languages) {
            (Some(language), None) => vec![language],
            (None, Some(languages)) => languages,
            (Some(_), Some(_)) => {
                return Err(CliError::Validation {
                    reason: format!(
                        "path context `{}` must not set both `language` and `languages`",
                        context.path
                    ),
                });
            }
            (None, None) => {
                return Err(CliError::Validation {
                    reason: format!(
                        "path context `{}` must set either `language` or `languages`",
                        context.path
                    ),
                });
            }
        };

        contexts.push(PathLanguageContext {
            path_prefix: context.path,
            languages,
        });
    }

    let config = ProjectActivationConfig {
        default_languages: raw.project.default_languages,
        contexts,
    };
    config.validate()?;
    Ok((selectors, config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch_config(dir: &Path, body: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(".elastane.toml");
        fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn nearest_config_prefers_the_ingested_directory_over_an_ancestor() {
        let root = tempfile::tempdir().unwrap();
        touch_config(root.path(), "");
        let nested = touch_config(&root.path().join("docs"), "");
        let found = find_nearest_config(&root.path().join("docs"), Some(root.path()));
        assert_eq!(found, Some(nested));
    }

    #[test]
    fn nearest_config_inherits_the_ancestor_file_inside_the_ceiling() {
        let root = tempfile::tempdir().unwrap();
        let top = touch_config(root.path(), "");
        fs::create_dir_all(root.path().join("docs/deep")).unwrap();
        let found = find_nearest_config(&root.path().join("docs/deep"), Some(root.path()));
        assert_eq!(found, Some(top));
    }

    #[test]
    fn nearest_config_stops_at_the_ceiling() {
        let outer = tempfile::tempdir().unwrap();
        touch_config(outer.path(), "");
        let repo = outer.path().join("repo");
        fs::create_dir_all(repo.join("docs")).unwrap();
        assert_eq!(find_nearest_config(&repo.join("docs"), Some(&repo)), None);
        // With no ceiling the same walk reaches the file above.
        assert!(find_nearest_config(&repo.join("docs"), None).is_some());
    }

    #[test]
    fn nearest_config_checks_only_the_start_when_it_is_outside_the_ceiling() {
        let outer = tempfile::tempdir().unwrap();
        touch_config(outer.path(), "");
        let elsewhere = tempfile::tempdir().unwrap();
        let start = elsewhere.path().join("sub");
        fs::create_dir_all(&start).unwrap();
        assert_eq!(find_nearest_config(&start, Some(outer.path())), None);
    }

    #[test]
    fn a_corpus_whose_own_file_names_it_is_rooted_at_the_directory() {
        let root = tempfile::tempdir().unwrap();
        touch_config(&root.path().join("wiki"), "[ingest]\nsource_system = \"wiki\"\n");
        assert_eq!(find_corpus_root(&root.path().join("wiki")), CorpusRoot::Directory);
        assert_eq!(CorpusRoot::Directory.unrooted_reason(), None);
    }

    #[test]
    fn a_corpus_named_only_on_the_command_line_has_no_root() {
        let root = tempfile::tempdir().unwrap();
        // No file, and a file that sets no name, both leave the name to the command line.
        fs::create_dir_all(root.path().join("bare")).unwrap();
        assert_eq!(find_corpus_root(&root.path().join("bare")), CorpusRoot::Unnamed);
        touch_config(&root.path().join("quiet"), "[ingest]\ndefault_branch = \"main\"\n");
        assert_eq!(find_corpus_root(&root.path().join("quiet")), CorpusRoot::Unnamed);
        // A name set only above is not the directory's own, so it roots nothing.
        touch_config(root.path(), "[ingest]\nsource_system = \"top\"\n");
        assert_eq!(find_corpus_root(&root.path().join("bare")), CorpusRoot::Unnamed);
        assert!(CorpusRoot::Unnamed.unrooted_reason().unwrap().contains("command line"));
    }

    #[test]
    fn a_file_above_that_names_the_corpus_again_makes_the_root_ambiguous() {
        let root = tempfile::tempdir().unwrap();
        let top = touch_config(root.path(), "[ingest]\nsource_system = \"top\"\n");
        // A file between them that sets no name does not matter. The walk goes on to the one that does.
        touch_config(&root.path().join("a"), "[defaults]\ninstance = \"local://x\"\n");
        touch_config(&root.path().join("a/wiki"), "[ingest]\nsource_system = \"wiki\"\n");
        let found = find_corpus_root(&root.path().join("a/wiki"));
        assert_eq!(found, CorpusRoot::Nested { ancestor: top.clone() });
        assert!(found.unrooted_reason().unwrap().contains(&top.display().to_string()));
    }

    #[test]
    fn an_unparseable_file_above_leaves_the_root_unknown_without_failing_the_run() {
        let root = tempfile::tempdir().unwrap();
        let broken = touch_config(root.path(), "this is not toml");
        touch_config(&root.path().join("wiki"), "[ingest]\nsource_system = \"wiki\"\n");
        // It may name the corpus too, so the directory is not taken as the root.
        let found = find_corpus_root(&root.path().join("wiki"));
        assert_eq!(
            found,
            CorpusRoot::Unreadable {
                ancestor: broken.clone()
            }
        );
        assert!(found.unrooted_reason().unwrap().contains(&broken.display().to_string()));
    }

    #[test]
    fn the_root_lookup_reads_only_the_corpus_name_of_a_file_above() {
        // A file above that sets an instance and selectors but no corpus name does not move the root or the config.
        let root = tempfile::tempdir().unwrap();
        touch_config(
            root.path(),
            "[defaults]\ninstance = \"local://other\"\n[project.selectors]\nproject = \"web\"\n",
        );
        touch_config(&root.path().join("wiki"), "[ingest]\nsource_system = \"wiki\"\n");
        assert_eq!(find_corpus_root(&root.path().join("wiki")), CorpusRoot::Directory);
    }

    #[test]
    fn a_nested_file_carries_its_own_default_branch() {
        let root = tempfile::tempdir().unwrap();
        let top = touch_config(root.path(), "[ingest]\ndefault_branch = \"main\"\n");
        let nested = touch_config(&root.path().join("docs"), "[ingest]\nsource_system = \"wiki\"\n");
        assert_eq!(load_ingest_default_branch(&top).unwrap().as_deref(), Some("main"));
        assert_eq!(load_ingest_default_branch(&nested).unwrap(), None);
    }

    #[test]
    fn an_empty_default_branch_counts_as_absent() {
        let root = tempfile::tempdir().unwrap();
        let path = touch_config(root.path(), "[ingest]\ndefault_branch = \"  \"\n");
        assert_eq!(load_ingest_default_branch(&path).unwrap(), None);
    }

    #[test]
    fn parses_single_language_context() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]

[[project.contexts]]
path = "backend/"
language = "golang"
"#,
        )
        .unwrap();

        let config = load_project_activation_config(&path).unwrap();
        assert_eq!(config.default_languages, None);
        assert_eq!(config.contexts.len(), 1);
        assert_eq!(config.contexts[0].path_prefix, "backend/");
        assert_eq!(config.contexts[0].languages, vec!["golang".to_string()]);
    }

    #[test]
    fn parses_multi_language_context_and_default_languages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]
default_languages = []

[[project.contexts]]
path = "frontend/"
languages = ["typescript", "svelte"]
"#,
        )
        .unwrap();

        let config = load_project_activation_config(&path).unwrap();
        assert_eq!(config.default_languages, Some(vec![]));
        assert_eq!(
            config.contexts[0].languages,
            vec!["typescript".to_string(), "svelte".to_string()]
        );
    }

    #[test]
    fn rejects_both_language_and_languages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]

[[project.contexts]]
path = "frontend/"
language = "typescript"
languages = ["svelte"]
"#,
        )
        .unwrap();

        let err = load_project_activation_config(&path).unwrap_err();
        assert!(matches!(err, CliError::Validation { .. }));
    }

    #[test]
    fn rejects_missing_language_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]

[[project.contexts]]
path = "frontend/"
"#,
        )
        .unwrap();

        let err = load_project_activation_config(&path).unwrap_err();
        assert!(matches!(err, CliError::Validation { .. }));
    }

    #[test]
    fn parses_defaults_instance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[defaults]
instance = "local://my-team-db"
"#,
        )
        .unwrap();

        let instance = load_project_defaults(&path).unwrap();
        assert_eq!(instance, Some("local://my-team-db".to_string()));
    }

    #[test]
    fn defaults_instance_is_none_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]
"#,
        )
        .unwrap();

        let instance = load_project_defaults(&path).unwrap();
        assert_eq!(instance, None);
    }

    #[test]
    fn parses_defaults_credential_command() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[defaults]
credential_command = "corp-idp-cli token --aud elastane"
"#,
        )
        .unwrap();

        let command = load_credential_command(&path).unwrap();
        assert_eq!(command, Some("corp-idp-cli token --aud elastane".to_string()));
    }

    #[test]
    fn credential_command_is_none_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[defaults]
instance = "local://my-db"
"#,
        )
        .unwrap();

        let command = load_credential_command(&path).unwrap();
        assert_eq!(command, None);
    }

    #[test]
    fn parses_ingest_source_system() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[ingest]
source_system = "confluence"
"#,
        )
        .unwrap();

        let system = load_ingest_source_system(&path).unwrap();
        assert_eq!(system, Some("confluence".to_string()));
    }

    #[test]
    fn ingest_source_system_is_none_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]
"#,
        )
        .unwrap();

        let system = load_ingest_source_system(&path).unwrap();
        assert_eq!(system, None);
    }

    #[test]
    fn load_full_config_parses_selectors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]

[project.selectors]
project = "payments-api"
language = "golang"

[[project.contexts]]
path = "backend/"
language = "golang"
"#,
        )
        .unwrap();

        let (selectors, config) = load_full_project_config(&path).unwrap();
        assert_eq!(
            selectors.get("project").unwrap(),
            &BTreeSet::from(["payments-api".to_string()])
        );
        assert_eq!(
            selectors.get("language").unwrap(),
            &BTreeSet::from(["golang".to_string()])
        );
        assert_eq!(config.contexts.len(), 1);
    }

    #[test]
    fn load_full_config_parses_multi_value_selectors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]

[project.selectors]
language = ["golang", "typescript"]
"#,
        )
        .unwrap();

        let (selectors, _) = load_full_project_config(&path).unwrap();
        assert_eq!(
            selectors.get("language").unwrap(),
            &BTreeSet::from(["golang".to_string(), "typescript".to_string()])
        );
    }

    #[test]
    fn parses_connector_section() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[connector]
source_base_url = "https://wiki.example.com/w/api.php"
source_collection = "ENG"
instance = "local://team-db"
credential_env = "MY_WIKI_TOKEN"
email = "ingest@example.com"
"#,
        )
        .unwrap();

        let cfg = load_connector_config(&path).unwrap();
        assert_eq!(
            cfg.source_base_url.as_deref(),
            Some("https://wiki.example.com/w/api.php")
        );
        assert_eq!(cfg.source_collection.as_deref(), Some("ENG"));
        assert_eq!(cfg.instance.as_deref(), Some("local://team-db"));
        assert_eq!(cfg.credential_env.as_deref(), Some("MY_WIKI_TOKEN"));
        assert_eq!(cfg.email.as_deref(), Some("ingest@example.com"));
    }

    #[test]
    fn connector_section_all_none_when_absent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(&path, "[project]\n").unwrap();

        let cfg = load_connector_config(&path).unwrap();
        assert_eq!(cfg, ConnectorFileConfig::default());
    }

    #[test]
    fn load_full_config_empty_selectors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".elastane.toml");
        fs::write(
            &path,
            r#"
[project]
"#,
        )
        .unwrap();

        let (selectors, config) = load_full_project_config(&path).unwrap();
        assert!(selectors.is_empty());
        assert!(config.contexts.is_empty());
    }

    fn target_of(body: &str) -> CliResult<BTreeMap<String, String>> {
        let dir = tempfile::tempdir().unwrap();
        let path = touch_config(dir.path(), body);
        load_ingest_target(&path)
    }

    #[test]
    fn the_ingest_target_is_one_value_per_key() {
        let target =
            target_of("[project.selectors]\nproject = [\"api\", \"lib\"]\n\n[ingest.target]\nproject = \"api\"\n")
                .unwrap();
        assert_eq!(target, BTreeMap::from([("project".to_string(), "api".to_string())]));
    }

    #[test]
    fn a_file_with_no_ingest_target_has_an_empty_one() {
        assert!(target_of("[ingest]\ndefault_branch = \"main\"\n").unwrap().is_empty());
        assert!(target_of("").unwrap().is_empty());
    }

    #[test]
    fn the_ingest_target_refuses_what_no_layer_match_can_use() {
        for (body, needle) in [
            ("[ingest.target]\nuser = \"alice\"\n", "never counts"),
            ("[ingest.target]\nlanguage = \"rust\"\n", "never counts"),
            ("[ingest.target]\nproject = [\"a\", \"b\"]\n", "is a list"),
            ("[ingest.target]\nproject = \"  \"\n", "is empty"),
        ] {
            let err = target_of(body).unwrap_err().to_string();
            assert!(err.contains(needle), "{body:?} gave: {err}");
            assert!(err.contains("[ingest.target]"), "{err}");
        }
    }

    #[test]
    fn the_ingest_target_table_sits_beside_the_other_ingest_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = touch_config(
            dir.path(),
            "[ingest]\nsource_system = \"wiki\"\ndefault_branch = \"main\"\n\n[ingest.target]\nproject = \"web\"\n",
        );
        assert_eq!(load_ingest_source_system(&path).unwrap().as_deref(), Some("wiki"));
        assert_eq!(load_ingest_default_branch(&path).unwrap().as_deref(), Some("main"));
        assert_eq!(load_ingest_target(&path).unwrap()["project"], "web");
    }
}
