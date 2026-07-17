//! Provider-agnostic LLM token-usage capture.
//!
//! Every LLM provider returns token-usage data in its response body and is
//! billed on tokens. `Usage` is the workspace's shared shape for those counts,
//! consumed by the structured-tracing event each provider emits at its parse
//! site. Per-field `Option<u32>` is load-bearing: `None` means the provider did
//! not report that field. Values are never fabricated, zero-filled, or derived
//! from the others — what the provider reports is what is stored.

/// Provider-agnostic token counts captured from one LLM response.
///
/// `cached_prompt_tokens` is a subset of `prompt_tokens`; `reasoning_tokens` is
/// a subset of `completion_tokens` (already billed inside the completion
/// figure). Dashboards subtract `cached_prompt_tokens` from `prompt_tokens`
/// when applying tiered prices, and treat `reasoning_tokens` as spend
/// visibility rather than additional cost.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub prompt_tokens: Option<u32>,
    pub completion_tokens: Option<u32>,
    pub total_tokens: Option<u32>,
    pub cached_prompt_tokens: Option<u32>,
    pub reasoning_tokens: Option<u32>,
}

impl Usage {
    /// An all-`None` instance, returned when a provider response carries no
    /// usage block at all.
    pub const EMPTY: Self = Self {
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
        cached_prompt_tokens: None,
        reasoning_tokens: None,
    };
}

// Bounded `provider` label values for the usage event. They match the
// lowercase strings the existing `#[tracing::instrument]` decorators already
// record on the embed/extract spans, so span-context and event-context joins
// (the downstream metrics layer) see the same value.
pub const PROVIDER_OPENAI: &str = "openai";
pub const PROVIDER_OPENROUTER: &str = "openrouter";
pub const PROVIDER_VOYAGE: &str = "voyage";
pub const PROVIDER_MISTRAL: &str = "mistral";
pub const PROVIDER_BEDROCK: &str = "bedrock";
pub const PROVIDER_OLLAMA: &str = "ollama";

/// Tracing target the usage event is published on. Exposed so the downstream
/// metrics layer's guard test can pin this contract without re-stringifying
/// the literal.
pub const USAGE_EVENT_TARGET: &str = "elastane::llm::usage";

/// Emits one structured usage event at a provider parse site.
///
/// The event carries `provider`, `model`, and `operation` plus the five token
/// fields. `Option<u32>` is recorded as-is: `Some(x)` becomes the integer, and
/// `None` is omitted entirely (`tracing`'s `Value` impl for `Option<T>` skips
/// the field), so a not-reported value is never confused with a reported zero.
/// The target `elastane::llm::usage` is the per-target filter knob for both
/// operators and the downstream metrics layer; the level is `debug` so the
/// default `info` `EnvFilter` elides the event until verbosity is raised.
pub fn emit_usage(provider: &'static str, model: &str, operation: &'static str, usage: Usage) {
    tracing::debug!(
        target: "elastane::llm::usage",
        provider,
        model,
        operation,
        prompt_tokens = usage.prompt_tokens,
        completion_tokens = usage.completion_tokens,
        total_tokens = usage.total_tokens,
        cached_prompt_tokens = usage.cached_prompt_tokens,
        reasoning_tokens = usage.reasoning_tokens,
    );
}

#[cfg(test)]
mod tests {
    use super::Usage;

    #[test]
    fn empty_has_no_reported_fields() {
        let usage = Usage::EMPTY;
        assert_eq!(usage.prompt_tokens, None);
        assert_eq!(usage.completion_tokens, None);
        assert_eq!(usage.total_tokens, None);
        assert_eq!(usage.cached_prompt_tokens, None);
        assert_eq!(usage.reasoning_tokens, None);
    }

    #[test]
    fn default_matches_empty() {
        assert_eq!(Usage::default(), Usage::EMPTY);
    }
}
