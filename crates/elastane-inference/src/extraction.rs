use std::sync::Arc;

use async_trait::async_trait;

use crate::Result;

/// Classification of memory content for extraction prompt selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryType {
    Semantic,
    Procedural,
    Episodic,
}

impl MemoryType {
    pub(crate) fn as_prompt_label(self) -> &'static str {
        match self {
            Self::Semantic => "semantic",
            Self::Procedural => "procedural",
            Self::Episodic => "episodic",
        }
    }
}

/// Caller-supplied extraction settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractionContext {
    pub memory_type: MemoryType,
    pub prompt_override: Option<String>,
}

impl ExtractionContext {
    /// Creates a context for the given memory type.
    pub fn new(memory_type: MemoryType) -> Self {
        Self {
            memory_type,
            prompt_override: None,
        }
    }

    /// Replaces the default prompt with a caller-provided prompt.
    pub fn with_prompt_override(mut self, prompt_override: impl Into<String>) -> Self {
        self.prompt_override = Some(prompt_override.into());
        self
    }

    pub(crate) fn prompt(&self) -> String {
        self.prompt_override
            .clone()
            .unwrap_or_else(|| default_prompt_for(self.memory_type).to_owned())
    }
}

/// Async provider for extracting graph-ready facts from text.
#[async_trait]
pub trait ExtractionProvider: Send + Sync {
    /// Extracts facts, entities, and relations from one input text.
    async fn extract(&self, text: &str, context: &ExtractionContext) -> Result<ExtractionResult>;
}

/// Forward through a shared handle so a built `Arc<dyn ExtractionProvider>` can be
/// wrapped (e.g. by `RateLimited`) without re-plumbing the provider builder.
#[async_trait]
impl<T: ExtractionProvider + ?Sized> ExtractionProvider for Arc<T> {
    async fn extract(&self, text: &str, context: &ExtractionContext) -> Result<ExtractionResult> {
        (**self).extract(text, context).await
    }
}

/// Flat extraction output mirroring the established Python shape.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct ExtractionResult {
    pub facts: Vec<Fact>,
    pub entities: Vec<Entity>,
    pub relations: Vec<Relation>,
}

/// Extracted fact statement.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Fact {
    pub text: String,
}

/// Extracted entity reference.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Entity {
    pub name: String,
    pub entity_type: String,
}

/// Extracted relation between two entities.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Relation {
    pub source: String,
    pub target: String,
    pub relation_type: String,
}

/// Returns the built-in extraction prompt for the given memory type.
pub fn default_prompt_for(memory_type: MemoryType) -> &'static str {
    match memory_type {
        MemoryType::Semantic => SEMANTIC_PROMPT,
        MemoryType::Procedural => PROCEDURAL_PROMPT,
        MemoryType::Episodic => EPISODIC_PROMPT,
    }
}

const SEMANTIC_PROMPT: &str = "Extract structured memories from the user text. Return JSON with exactly these top-level keys: facts, entities, relations. facts is an array of objects with {\"text\"}. entities is an array of objects with {\"name\", \"entity_type\"}. relations is an array of objects with {\"source\", \"target\", \"relation_type\"}. Do not include prose, markdown, or extra keys. Focus on durable knowledge, definitions, preferences, and reusable facts.";

const PROCEDURAL_PROMPT: &str = "Extract structured memories from the user text. Return JSON with exactly these top-level keys: facts, entities, relations. facts is an array of objects with {\"text\"}. entities is an array of objects with {\"name\", \"entity_type\"}. relations is an array of objects with {\"source\", \"target\", \"relation_type\"}. Do not include prose, markdown, or extra keys. Focus on instructions, workflows, repeatable steps, and operational guidance.";

const EPISODIC_PROMPT: &str = "Extract structured memories from the user text. Return JSON with exactly these top-level keys: facts, entities, relations. facts is an array of objects with {\"text\"}. entities is an array of objects with {\"name\", \"entity_type\"}. relations is an array of objects with {\"source\", \"target\", \"relation_type\"}. Do not include prose, markdown, or extra keys. Focus on concrete events, decisions, actions taken, and time-bound interactions.";

#[cfg(test)]
mod tests {
    use super::{ExtractionContext, MemoryType, default_prompt_for};

    #[test]
    fn default_prompts_exist_for_all_memory_types() {
        for memory_type in [MemoryType::Semantic, MemoryType::Procedural, MemoryType::Episodic] {
            let prompt = default_prompt_for(memory_type);
            assert!(!prompt.trim().is_empty());
            assert!(prompt.contains("facts"));
            assert!(prompt.contains("entities"));
            assert!(prompt.contains("relations"));
        }
    }

    #[test]
    fn prompt_override_replaces_default_prompt() {
        let context = ExtractionContext::new(MemoryType::Semantic).with_prompt_override("custom");

        assert_eq!(context.prompt(), "custom");
    }

    #[test]
    fn default_prompt_uses_memory_type() {
        let context = ExtractionContext::new(MemoryType::Procedural);

        assert_eq!(context.prompt(), default_prompt_for(MemoryType::Procedural));
        assert!(context.prompt().contains("workflows"));
    }
}
