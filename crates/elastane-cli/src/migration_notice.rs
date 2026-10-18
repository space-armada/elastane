//! The notice printed after a state-invalidating config change.
//!
//! A cached configuration is state-invalidating when changing it leaves persisted data
//! inconsistent with the new value. The mutator that makes such a change owes the operator a
//! structured notice. It names the stale cache, the inconsistent data, and the exact steps
//! that restore consistency.
//!
//! [`MigrationNotice`] is that notice. It cannot be built without at least one follow-up
//! step. [`MigrationNotice::render`] is pure. [`MigrationNotice::emit`] writes the rendered
//! block straight to stderr, so a log filter cannot drop it. The same value serializes into
//! `--json` output.

use std::fmt::Write as _;

use elastane_core::EmbeddingConfig;
use serde::Serialize;

/// Where the operator can read the full migration procedure.
const DOCS_PATH: &str = "docs/operations/embedding-migration.md";

/// Raised when a notice is built with no follow-up steps.
#[derive(Debug, thiserror::Error)]
#[error("a migration notice needs at least one follow-up step")]
pub(crate) struct EmptySteps;

/// The cache that holds the old configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StaleCache {
    /// The embedding provider and config id a server builds once at start.
    ServerEmbeddingProvider,
}

impl StaleCache {
    fn describe(self) -> &'static str {
        match self {
            Self::ServerEmbeddingProvider => {
                "the embedding provider and config id that a server builds once, when it starts"
            }
        }
    }
}

/// Whether the model artifact digest changed in this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DigestState {
    /// The digest is the same, or neither config records one.
    Unchanged,
    /// A previously recorded digest was replaced by a different one.
    Changed,
    /// A first digest was recorded over a config that had none. Nothing proves the stored
    /// vectors came from those weights.
    Unverified,
}

/// What the pre-write scan found, relative to the new config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Classification {
    /// The provider, model, or dimensions differ from the previous config.
    pub tuple_changed: bool,
    pub digest: DigestState,
    /// Nodes with no embedding config stamp.
    pub pending_unstamped: u64,
    /// Nodes stamped with a config id other than the target.
    pub pending_other_stamp: u64,
}

impl Classification {
    pub(crate) fn pending_total(&self) -> u64 {
        self.pending_unstamped + self.pending_other_stamp
    }

    /// True when this run changed the config, as opposed to leaving a backlog
    /// from an earlier change.
    pub(crate) fn changed_this_run(&self) -> bool {
        self.tuple_changed || self.digest != DigestState::Unchanged
    }

    /// True when persisted data does not match the new config: nodes are pending, or the model
    /// digest changed. A zero-pending run with no digest change has nothing to migrate.
    pub(crate) fn requires_notice(&self) -> bool {
        self.pending_total() > 0 || self.digest != DigestState::Unchanged
    }
}

/// True when the provider, model, or dimensions differ. `api_key_env` and the digest do not
/// count.
fn tuple_differs(previous: &EmbeddingConfig, new: &EmbeddingConfig) -> bool {
    previous.provider != new.provider || previous.model != new.model || previous.dimensions != new.dimensions
}

/// True when the tuple or the digest differs. This is when a previous config is acknowledged.
pub(crate) fn config_differs(previous: &EmbeddingConfig, new: &EmbeddingConfig) -> bool {
    tuple_differs(previous, new) || previous.digest != new.digest
}

/// Classifies the new config against the previous one and the pending counts.
///
/// With no previous config, the tuple counts as changed. A first config over unstamped nodes is
/// a change made this run, not a backlog from an earlier one. The digest has nothing to compare
/// against, so it is `Unchanged`.
pub(crate) fn classify(
    previous: Option<&EmbeddingConfig>,
    new: &EmbeddingConfig,
    pending_unstamped: u64,
    pending_other_stamp: u64,
) -> Classification {
    let (tuple_changed, digest) = match previous {
        None => (true, DigestState::Unchanged),
        Some(prev) => {
            let digest = match (prev.digest.as_deref(), new.digest.as_deref()) {
                (Some(a), Some(b)) if a != b => DigestState::Changed,
                (None, Some(_)) => DigestState::Unverified,
                _ => DigestState::Unchanged,
            };
            (tuple_differs(prev, new), digest)
        }
    };
    Classification {
        tuple_changed,
        digest,
        pending_unstamped,
        pending_other_stamp,
    }
}

/// One side of a config diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ConfigSummary {
    pub provider: String,
    pub model: String,
    pub dimensions: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

impl From<&EmbeddingConfig> for ConfigSummary {
    fn from(config: &EmbeddingConfig) -> Self {
        Self {
            provider: config.provider.clone(),
            model: config.model.clone(),
            dimensions: config.dimensions,
            digest: config.digest.clone(),
        }
    }
}

impl ConfigSummary {
    fn describe(&self) -> String {
        let digest = self.digest.as_deref().unwrap_or("none");
        format!(
            "{}/{} ({} dimensions, digest {})",
            self.provider, self.model, self.dimensions, digest
        )
    }
}

/// The previous and new config, shown next to the counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ConfigDiff {
    /// Absent on the first config for a database.
    pub previous: Option<ConfigSummary>,
    pub new: ConfigSummary,
}

/// What must hold before a step's command can succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Precondition {
    /// The provider credentials are exported under the configured variable.
    ProviderCredentials { api_key_env: String },
    /// The local Ollama server is running with the model available.
    LocalOllama { model: String },
    /// AWS credentials resolve through the default credential chain. Bedrock never reads
    /// `api_key_env`.
    AwsCredentials,
}

impl Precondition {
    fn describe(&self) -> String {
        match self {
            Self::AwsCredentials => {
                "make AWS credentials available through the default credential chain (environment, profile, \
                 or instance role)"
                    .to_string()
            }
            Self::ProviderCredentials { api_key_env } => {
                format!("export the provider credentials under {api_key_env}")
            }
            Self::LocalOllama { model } => {
                format!("run the local Ollama server with the model {model} available")
            }
        }
    }
}

/// The precondition for reembedding under `config`, by how its provider gets credentials.
///
/// `ollama` needs a running local server. `bedrock` authenticates through the AWS default
/// credential chain and never reads `api_key_env`. Every other provider reads a key named by
/// `api_key_env`. That includes the test fake, which reads nothing but is never configured by
/// an operator.
pub(crate) fn reembed_precondition(config: &EmbeddingConfig) -> Precondition {
    match config.provider.as_str() {
        "ollama" => Precondition::LocalOllama {
            model: config.model.clone(),
        },
        "bedrock" => Precondition::AwsCredentials,
        _ => Precondition::ProviderCredentials {
            api_key_env: config.api_key_env.clone(),
        },
    }
}

/// One ordered follow-up action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Step {
    /// The command as an argv array, program first. Absent when the step has no single
    /// command, such as starting a server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub precondition: Option<Precondition>,
    /// Index into `command` of the database name, which is shell-quoted when rendered.
    /// Other words are literal.
    #[serde(skip)]
    database_arg: Option<usize>,
}

impl Step {
    /// `db reembed --all-layers --dry-run <name>`, to preview the migration.
    pub(crate) fn reembed_preview(database: &str) -> Self {
        let (argv, name_index) = reembed_argv(database, true);
        Self {
            command: Some(argv),
            reason: "preview which nodes reembed will migrate, without changing anything".to_string(),
            precondition: None,
            database_arg: Some(name_index),
        }
    }

    /// `db reembed --all-layers <name>`, which migrates the pending nodes.
    pub(crate) fn reembed(database: &str, precondition: Precondition) -> Self {
        let (argv, name_index) = reembed_argv(database, false);
        Self {
            command: Some(argv),
            reason: "re-embed every pending node under the new configuration".to_string(),
            precondition: Some(precondition),
            database_arg: Some(name_index),
        }
    }

    /// Start the server only after reembed completes. No server can be running on the
    /// database while the config changes, so this is a start, not a restart.
    pub(crate) fn start_server() -> Self {
        Self {
            command: None,
            reason: "start the server after reembed completes, so it loads the new configuration".to_string(),
            precondition: None,
            database_arg: None,
        }
    }

    fn render_command(&self) -> Option<String> {
        let argv = self.command.as_ref()?;
        let words: Vec<String> = argv
            .iter()
            .enumerate()
            .map(|(i, word)| {
                if self.database_arg == Some(i) {
                    shell_quote(word)
                } else {
                    word.clone()
                }
            })
            .collect();
        Some(words.join(" "))
    }
}

/// Builds the reembed argv and returns the index of the database name.
///
/// The name goes last, so its index is the final slot. A name that starts with `-` is
/// preceded by `--`, so the parser cannot read it as an option.
fn reembed_argv(database: &str, dry_run: bool) -> (Vec<String>, usize) {
    let mut argv: Vec<String> = ["elastane", "db", "reembed", "--all-layers"]
        .into_iter()
        .map(String::from)
        .collect();
    if dry_run {
        argv.push("--dry-run".to_string());
    }
    if database.starts_with('-') {
        argv.push("--".to_string());
    }
    argv.push(database.to_string());
    let name_index = argv.len() - 1;
    (argv, name_index)
}

/// The standard follow-up for pending embeddings: preview, reembed, start.
pub(crate) fn reembed_steps(database: &str, precondition: Precondition) -> Vec<Step> {
    vec![
        Step::reembed_preview(database),
        Step::reembed(database, precondition),
        Step::start_server(),
    ]
}

/// Quotes a word for a POSIX shell, only when it needs quoting.
///
/// A word is left bare when it is non-empty and holds only characters the shell treats
/// literally. Quoting does not stop a parser from reading a leading `-` as an option.
pub(crate) fn shell_quote(word: &str) -> String {
    let safe_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '@' | '%' | '+' | '=' | ',' | '-');
    let needs_quote = word.is_empty() || !word.chars().all(safe_char);
    if !needs_quote {
        return word.to_string();
    }
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// A structured warning that persisted state no longer matches a cached value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct MigrationNotice {
    database: String,
    stale_cache: StaleCache,
    classification: Classification,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<ConfigDiff>,
    steps: Vec<Step>,
}

impl MigrationNotice {
    /// Builds a notice. Fails when `steps` is empty.
    pub(crate) fn new(
        database: &str,
        stale_cache: StaleCache,
        classification: Classification,
        config: Option<ConfigDiff>,
        steps: Vec<Step>,
    ) -> Result<Self, EmptySteps> {
        if steps.is_empty() {
            return Err(EmptySteps);
        }
        Ok(Self {
            database: database.to_string(),
            stale_cache,
            classification,
            config,
            steps,
        })
    }

    /// Renders the notice as a text block. Pure.
    pub(crate) fn render(&self) -> String {
        let c = &self.classification;
        let mut out = String::new();
        let name = shell_quote(&self.database);

        if c.changed_this_run() {
            let _ = writeln!(
                out,
                "Migration required: the embedding configuration for {name} changed."
            );
        } else {
            let _ = writeln!(
                out,
                "Migration pending: {} node(s) in {name} still need re-embedding from an earlier change.",
                c.pending_total()
            );
        }

        let _ = writeln!(out, "\nStale cache: {}.", self.stale_cache.describe());

        let _ = writeln!(out, "\nInconsistent data:");
        if c.pending_unstamped > 0 {
            let _ = writeln!(
                out,
                "  - {} node(s) have no embedding config stamp",
                c.pending_unstamped
            );
        }
        if c.pending_other_stamp > 0 {
            let _ = writeln!(
                out,
                "  - {} node(s) are stamped with a different embedding config",
                c.pending_other_stamp
            );
        }
        match c.digest {
            DigestState::Unchanged => {}
            DigestState::Changed => {
                let _ = writeln!(
                    out,
                    "  - the model digest changed, so stored vectors came from the previous weights"
                );
            }
            DigestState::Unverified => {
                let _ = writeln!(
                    out,
                    "  - a model digest is newly recorded, but nothing proves the stored vectors came from those weights"
                );
            }
        }
        if c.tuple_changed {
            let _ = writeln!(
                out,
                "  - the provider, model, or dimensions changed, so stored vectors are in another vector space"
            );
        }

        if let Some(diff) = &self.config {
            let previous = diff
                .previous
                .as_ref()
                .map_or_else(|| "none".to_string(), ConfigSummary::describe);
            let _ = writeln!(out, "\nConfiguration:");
            let _ = writeln!(out, "  previous: {previous}");
            let _ = writeln!(out, "  new:      {}", diff.new.describe());
        }

        let _ = writeln!(out, "\nNext steps:");
        for (i, step) in self.steps.iter().enumerate() {
            let _ = writeln!(out, "  {}. {}", i + 1, step.reason);
            if let Some(command) = step.render_command() {
                let _ = writeln!(out, "     $ {command}");
            }
            if let Some(pre) = &step.precondition {
                let _ = writeln!(out, "     Before running: {}.", pre.describe());
            }
        }

        let _ = writeln!(out, "\nSee {DOCS_PATH} for details.");
        out
    }

    /// Writes the rendered block to stderr. This bypasses `tracing`, so an `ELASTANE_LOG`
    /// filter cannot drop it.
    pub(crate) fn emit(&self) {
        eprint!("{}", self.render());
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    fn fresh_change() -> Classification {
        Classification {
            tuple_changed: true,
            digest: DigestState::Unchanged,
            pending_unstamped: 2,
            pending_other_stamp: 5,
        }
    }

    fn diff() -> ConfigDiff {
        ConfigDiff {
            previous: Some(ConfigSummary {
                provider: "openai".into(),
                model: "text-embedding-3-small".into(),
                dimensions: 1536,
                digest: None,
            }),
            new: ConfigSummary {
                provider: "ollama".into(),
                model: "nomic-embed-text".into(),
                dimensions: 768,
                digest: Some("sha256:abc".into()),
            },
        }
    }

    fn notice(database: &str, classification: Classification, config: Option<ConfigDiff>) -> MigrationNotice {
        let steps = reembed_steps(
            database,
            Precondition::ProviderCredentials {
                api_key_env: "EMBED_KEY".into(),
            },
        );
        MigrationNotice::new(
            database,
            StaleCache::ServerEmbeddingProvider,
            classification,
            config,
            steps,
        )
        .unwrap()
    }

    fn config(provider: &str, model: &str, dimensions: usize, digest: Option<&str>) -> EmbeddingConfig {
        EmbeddingConfig {
            provider: provider.into(),
            model: model.into(),
            dimensions,
            api_key_env: "KEY".into(),
            digest: digest.map(String::from),
        }
    }

    #[test]
    fn empty_database_is_silent() {
        let prev = config("openai", "m", 8, None);
        for previous in [None, Some(&prev)] {
            let c = classify(previous, &prev, 0, 0);
            assert!(!c.requires_notice());
        }
    }

    #[test]
    fn first_config_over_unstamped_nodes_is_a_change() {
        let new = config("openai", "m", 8, None);
        let c = classify(None, &new, 3, 0);
        assert!(c.requires_notice());
        assert!(c.tuple_changed);
        assert!(c.changed_this_run());
    }

    #[test]
    fn first_ollama_config_on_empty_database_is_silent() {
        let new = config("ollama", "m", 8, Some("sha256:a"));
        assert_eq!(classify(None, &new, 0, 0).digest, DigestState::Unchanged);
        assert!(!classify(None, &new, 0, 0).requires_notice());
    }

    #[test]
    fn identical_rerun_is_silent() {
        let prev = config("ollama", "m", 8, Some("sha256:a"));
        let c = classify(Some(&prev), &prev, 0, 0);
        assert!(!c.requires_notice());
        assert!(!c.changed_this_run());
    }

    #[test]
    fn api_key_env_only_change_is_silent_without_backlog() {
        let prev = config("openai", "m", 8, None);
        let mut new = prev.clone();
        new.api_key_env = "OTHER".into();
        assert!(!classify(Some(&prev), &new, 0, 0).requires_notice());
        assert!(!config_differs(&prev, &new));
    }

    #[test]
    fn backlog_without_change_is_still_pending() {
        let prev = config("openai", "m", 8, None);
        let c = classify(Some(&prev), &prev, 0, 4);
        assert!(c.requires_notice());
        assert!(!c.changed_this_run());
        let text = notice("db", c, None).render();
        assert!(text.contains("Migration pending: 4 node(s)"));
    }

    #[test]
    fn digest_changed_and_unverified_fire_without_pending_nodes() {
        let some_a = config("ollama", "m", 8, Some("sha256:a"));
        let some_b = config("ollama", "m", 8, Some("sha256:b"));
        let none = config("ollama", "m", 8, None);
        let changed = classify(Some(&some_a), &some_b, 0, 0);
        assert_eq!(changed.digest, DigestState::Changed);
        assert!(changed.requires_notice());
        let unverified = classify(Some(&none), &some_a, 0, 0);
        assert_eq!(unverified.digest, DigestState::Unverified);
        assert!(unverified.requires_notice());
        assert_eq!(classify(Some(&some_a), &none, 0, 0).digest, DigestState::Unchanged);
    }

    #[test]
    fn tuple_change_fires_over_pending_nodes() {
        let prev = config("openai", "m", 8, None);
        for new in [
            config("voyage", "m", 8, None),
            config("openai", "other", 8, None),
            config("openai", "m", 16, None),
        ] {
            let c = classify(Some(&prev), &new, 0, 2);
            assert!(c.tuple_changed);
            assert!(c.requires_notice());
            assert!(c.changed_this_run());
            assert!(config_differs(&prev, &new));
        }
    }

    #[test]
    fn revert_to_fully_stamped_config_is_silent() {
        let prev = config("voyage", "m", 8, None);
        let new = config("openai", "m", 8, None);
        let c = classify(Some(&prev), &new, 0, 0);
        assert!(c.tuple_changed);
        assert!(!c.requires_notice());
    }

    #[test]
    fn empty_steps_fail() {
        let result = MigrationNotice::new(
            "db",
            StaleCache::ServerEmbeddingProvider,
            fresh_change(),
            None,
            Vec::new(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn quoter_handles_hard_names() {
        assert_eq!(shell_quote("plain-name_1.x"), "plain-name_1.x");
        assert_eq!(shell_quote("my db"), "'my db'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("-flag"), "-flag");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn renders_fresh_change() {
        let text = notice("mydb", fresh_change(), Some(diff())).render();
        assert!(text.contains("Migration required"));
        assert!(text.contains("2 node(s) have no embedding config stamp"));
        assert!(text.contains("5 node(s) are stamped with a different embedding config"));
        assert!(text.contains("previous: openai/text-embedding-3-small (1536 dimensions, digest none)"));
        assert!(text.contains("$ elastane db reembed --all-layers --dry-run mydb\n"));
        assert!(text.contains("$ elastane db reembed --all-layers mydb\n"));
        assert!(text.contains("export the provider credentials under EMBED_KEY"));
        assert!(text.contains("start the server after reembed completes"));
        assert!(!text.contains("restart"));
        assert!(!text.contains("migrate-metadata"));
        assert!(!text.contains("--force"));
        assert!(text.ends_with("See docs/operations/embedding-migration.md for details.\n"));
    }

    #[test]
    fn renders_still_pending_backlog() {
        let c = Classification {
            tuple_changed: false,
            digest: DigestState::Unchanged,
            pending_unstamped: 0,
            pending_other_stamp: 4,
        };
        let text = notice("mydb", c, None).render();
        assert!(text.contains("Migration pending: 4 node(s)"));
        assert!(text.contains("still need re-embedding"));
        assert!(!text.contains("Migration required"));
        assert!(!text.contains("Configuration:"));
    }

    #[test]
    fn digest_states_render_distinctly() {
        let mut c = fresh_change();
        c.tuple_changed = false;
        c.digest = DigestState::Changed;
        let changed = notice("mydb", c, None).render();
        c.digest = DigestState::Unverified;
        let unverified = notice("mydb", c, None).render();
        assert!(changed.contains("the model digest changed"));
        assert!(!changed.contains("nothing proves"));
        assert!(unverified.contains("nothing proves"));
        assert!(!unverified.contains("the model digest changed"));
    }

    #[test]
    fn renders_quoted_database_name() {
        let text = notice("my db", fresh_change(), None).render();
        assert!(text.contains("$ elastane db reembed --all-layers --dry-run 'my db'\n"));
        assert!(text.contains("$ elastane db reembed --all-layers 'my db'\n"));
    }

    #[test]
    fn leading_dash_name_follows_double_dash() {
        let text = notice("-odd", fresh_change(), None).render();
        assert!(text.contains("$ elastane db reembed --all-layers --dry-run -- -odd\n"));
        assert!(text.contains("$ elastane db reembed --all-layers -- -odd\n"));
    }

    #[test]
    fn ollama_precondition_renders() {
        let steps = reembed_steps("d", Precondition::LocalOllama { model: "nomic".into() });
        let n = MigrationNotice::new("d", StaleCache::ServerEmbeddingProvider, fresh_change(), None, steps).unwrap();
        assert!(
            n.render()
                .contains("run the local Ollama server with the model nomic available")
        );
    }

    #[test]
    fn precondition_follows_how_the_provider_gets_credentials() {
        assert_eq!(
            reembed_precondition(&config("bedrock", "m", 8, None)),
            Precondition::AwsCredentials
        );
        assert_eq!(
            reembed_precondition(&config("ollama", "nomic", 8, None)),
            Precondition::LocalOllama { model: "nomic".into() }
        );
        for provider in ["openai", "openrouter", "mistral", "voyage"] {
            assert_eq!(
                reembed_precondition(&config(provider, "m", 8, None)),
                Precondition::ProviderCredentials {
                    api_key_env: "KEY".into()
                }
            );
        }
    }

    #[test]
    fn aws_precondition_renders_and_serializes() {
        let steps = reembed_steps("d", Precondition::AwsCredentials);
        let n = MigrationNotice::new("d", StaleCache::ServerEmbeddingProvider, fresh_change(), None, steps).unwrap();
        let text = n.render();
        assert!(text.contains("AWS credentials available through the default credential chain"));
        assert!(!text.contains("export the provider credentials"));
        let value = serde_json::to_value(&n).unwrap();
        assert_eq!(value["steps"][1]["precondition"]["kind"], "aws_credentials");
    }

    #[test]
    fn json_keeps_argv_and_digest_state() {
        let mut c = fresh_change();
        c.digest = DigestState::Unverified;
        let value = serde_json::to_value(notice("my db", c, Some(diff()))).unwrap();
        assert_eq!(value["classification"]["digest"], "unverified");
        assert_eq!(value["steps"][0]["command"][5], "my db");
        assert_eq!(value["steps"][1]["precondition"]["kind"], "provider_credentials");
        assert!(value["steps"][2].get("command").is_none());
        assert!(value["steps"][2].get("precondition").is_none());
        assert!(value.get("config").is_some());
        let bare = serde_json::to_value(notice("db", fresh_change(), None)).unwrap();
        assert!(bare.get("config").is_none());
    }

    #[test]
    fn every_step_command_parses() {
        for name in ["mydb", "my db", "it's", "default", "-odd", "--all-layers"] {
            let n = notice(name, fresh_change(), None);
            let mut parsed = 0;
            for step in &n.steps {
                if let Some(argv) = &step.command {
                    let cli =
                        crate::Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("{argv:?} failed to parse: {e}"));
                    match cli.command {
                        crate::Command::Db {
                            action: crate::DbAction::Reembed { name: parsed_name, .. },
                        } => assert_eq!(parsed_name, name),
                        other => panic!("expected db reembed, got {other:?}"),
                    }
                    parsed += 1;
                }
            }
            assert_eq!(parsed, 2);
        }
    }
}
