use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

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
}

#[derive(Debug, Default, Deserialize)]
struct DefaultsSection {
    instance: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct IngestSection {
    source_system: Option<String>,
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
}
