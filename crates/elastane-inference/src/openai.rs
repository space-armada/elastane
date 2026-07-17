use std::ops::ControlFlow;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};

use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::extraction::{ExtractionContext, ExtractionProvider, ExtractionResult};
use crate::usage::Usage;
use crate::verifier::{FactJudgment, FactVerdict, FactVerifier};
use crate::{Error, Result};

const PROVIDER: &str = "OpenAI";
const DEFAULT_EMBEDDING_BATCH_SIZE: usize = 2048;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// OpenAI embedding provider with provider-aware internal chunking.
#[derive(Clone, Debug)]
pub struct OpenAiEmbeddingProvider {
    client: Client,
    endpoint: Url,
    api_key: String,
    model: String,
    dimensions: usize,
    batch_size: usize,
}

/// OpenAI extraction provider using JSON-only chat completions.
#[derive(Clone, Debug)]
pub struct OpenAiExtractionProvider {
    client: Client,
    endpoint: Url,
    api_key: String,
    model: String,
    provider: &'static str,
}

/// OpenAI LLM-as-judge fact verifier using JSON-only chat completions. Reuses
/// the same chat-completions endpoint, model, and credential as extraction; it
/// adds no new infrastructure or model lock.
#[derive(Clone, Debug)]
pub struct OpenAiFactVerifier {
    client: Client,
    endpoint: Url,
    api_key: String,
    model: String,
    provider: &'static str,
}

/// System prompt instructing the judge to classify two fact statements and
/// return a strict-JSON verdict with a calibrated confidence. The four labels
/// match [`FactVerdict`]; `ambiguous` is the explicit escape for uncertainty.
const VERIFIER_PROMPT: &str = "You compare two factual statements and decide whether they assert the same proposition. Reply with JSON only, exactly these keys: verdict, confidence. verdict is one of: \"same\" (both assert the same proposition, including paraphrases), \"contradiction\" (one negates or conflicts with the other), \"unrelated\" (different propositions), \"ambiguous\" (you cannot tell). confidence is a number from 0 to 1 expressing how certain you are of the verdict. Do not include prose, markdown, or extra keys. Treat a statement and its negation as a contradiction, never as the same.";

impl OpenAiEmbeddingProvider {
    /// Creates a provider using the default OpenAI API base URL.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>, dimensions: usize) -> Result<Self> {
        Self::builder(api_key, model, dimensions).build()
    }

    /// Creates a configurable builder for the provider.
    pub fn builder(
        api_key: impl Into<String>,
        model: impl Into<String>,
        dimensions: usize,
    ) -> OpenAiEmbeddingProviderBuilder {
        OpenAiEmbeddingProviderBuilder {
            api_key: api_key.into(),
            model: model.into(),
            dimensions,
            base_url: "https://api.openai.com".to_owned(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            batch_size: DEFAULT_EMBEDDING_BATCH_SIZE,
        }
    }

    async fn embed_chunk(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let response = self
            .client
            .post(self.endpoint.clone())
            .bearer_auth(&self.api_key)
            .json(&EmbeddingRequest {
                model: &self.model,
                input: texts,
                dimensions: Some(self.dimensions),
            })
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let message = response
                .json::<OpenAiErrorEnvelope>()
                .await
                .map(|payload| payload.error.message)
                .unwrap_or_else(|_| status.canonical_reason().unwrap_or("unknown API error").to_owned());
            return Err(Error::EmbeddingApi {
                provider: PROVIDER,
                status: status.as_u16(),
                message,
            });
        }

        let payload: EmbeddingResponse = response.json().await?;
        let usage = payload.usage.as_ref().map(Usage::from).unwrap_or(Usage::EMPTY);
        crate::usage::emit_usage(crate::usage::PROVIDER_OPENAI, &self.model, "embed", usage);
        if payload.data.len() != texts.len() {
            return Err(Error::EmbeddingResponse {
                provider: PROVIDER,
                reason: format!(
                    "response contained {} embeddings for {} inputs",
                    payload.data.len(),
                    texts.len()
                ),
            });
        }

        let mut embeddings = vec![Vec::new(); texts.len()];
        for item in payload.data {
            if item.index >= texts.len() {
                return Err(Error::EmbeddingResponse {
                    provider: PROVIDER,
                    reason: format!("response index {} out of bounds for {} inputs", item.index, texts.len()),
                });
            }
            if item.embedding.len() != self.dimensions {
                return Err(Error::EmbeddingResponse {
                    provider: PROVIDER,
                    reason: format!(
                        "response dimensions {} did not match configured dimensions {}",
                        item.embedding.len(),
                        self.dimensions
                    ),
                });
            }
            embeddings[item.index] = item.embedding;
        }

        if embeddings.iter().any(Vec::is_empty) {
            return Err(Error::EmbeddingResponse {
                provider: PROVIDER,
                reason: "response omitted one or more embeddings".to_owned(),
            });
        }

        Ok(embeddings)
    }
}

impl OpenAiExtractionProvider {
    /// Creates a provider using the default OpenAI API base URL.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Result<Self> {
        Self::builder(api_key, model).build()
    }

    /// Creates a configurable builder for the provider.
    pub fn builder(api_key: impl Into<String>, model: impl Into<String>) -> OpenAiExtractionProviderBuilder {
        OpenAiExtractionProviderBuilder {
            api_key: api_key.into(),
            model: model.into(),
            base_url: "https://api.openai.com".to_owned(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            provider: crate::usage::PROVIDER_OPENAI,
        }
    }
}

impl OpenAiFactVerifier {
    /// Creates a verifier using the default OpenAI API base URL.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Result<Self> {
        Self::builder(api_key, model).build()
    }

    /// Creates a configurable builder for the verifier.
    pub fn builder(api_key: impl Into<String>, model: impl Into<String>) -> OpenAiFactVerifierBuilder {
        OpenAiFactVerifierBuilder {
            api_key: api_key.into(),
            model: model.into(),
            base_url: "https://api.openai.com".to_owned(),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            provider: crate::usage::PROVIDER_OPENAI,
        }
    }
}

#[async_trait]
impl EmbeddingProvider for OpenAiEmbeddingProvider {
    #[tracing::instrument(level = "info", skip_all, name = "embed", fields(provider = "openai", model = %self.model, count = texts.len()))]
    async fn embed(
        &self,
        texts: &[&str],
        _kind: EmbedKind,
        progress: Option<&ProgressCallback>,
    ) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Err(Error::EmptyInput);
        }

        let total = texts.len();
        let mut completed = 0usize;
        let mut all_embeddings = Vec::with_capacity(total);

        for (chunk_index, chunk) in texts.chunks(self.batch_size).enumerate() {
            tracing::debug!(chunk_index, chunk_size = chunk.len(), "embed chunk");
            let embeddings = self.embed_chunk(chunk).await?;
            completed += chunk.len();
            all_embeddings.extend(embeddings);

            if let Some(callback) = progress
                && let ControlFlow::Break(()) = callback(EmbedProgress { completed, total })
            {
                return Err(Error::Cancelled);
            }
        }

        Ok(all_embeddings)
    }

    fn model_id(&self) -> &str {
        &self.model
    }

    fn dimensions(&self) -> usize {
        self.dimensions
    }
}

#[async_trait]
impl BatchedEmbeddingProvider for OpenAiEmbeddingProvider {
    async fn embed_batch(&self, texts: &[&str], _kind: EmbedKind) -> Result<Vec<Vec<f32>>> {
        self.embed_chunk(texts).await
    }

    fn max_batch_size(&self) -> usize {
        self.batch_size
    }
}

/// Issues a JSON-only chat completion against `endpoint` and returns the first
/// choice's message content. Shared by extraction and verification so the
/// HTTP/JSON plumbing — auth, `json_object` response format, error-envelope
/// decoding, empty-content guard — lives in one place.
#[allow(clippy::too_many_arguments)]
async fn chat_completion_json(
    client: &Client,
    endpoint: &Url,
    api_key: &str,
    provider: &'static str,
    model: &str,
    operation: &'static str,
    system: &str,
    user: String,
) -> Result<String> {
    let response = client
        .post(endpoint.clone())
        .bearer_auth(api_key)
        .json(&ChatCompletionRequest {
            model,
            response_format: JsonResponseFormat {
                format_type: "json_object",
            },
            messages: vec![
                ChatMessage {
                    role: "system",
                    content: system.to_owned(),
                },
                ChatMessage {
                    role: "user",
                    content: user,
                },
            ],
        })
        .send()
        .await?;

    let status = response.status();
    if !status.is_success() {
        let message = response
            .json::<OpenAiErrorEnvelope>()
            .await
            .map(|payload| payload.error.message)
            .unwrap_or_else(|_| status.canonical_reason().unwrap_or("unknown API error").to_owned());
        return Err(Error::ExtractionApi {
            status: status.as_u16(),
            message,
        });
    }

    let payload: ChatCompletionResponse = response.json().await?;
    let usage = payload.usage.as_ref().map(Usage::from).unwrap_or(Usage::EMPTY);
    crate::usage::emit_usage(provider, model, operation, usage);
    let content = payload
        .choices
        .into_iter()
        .next()
        .ok_or_else(|| Error::ExtractionResponse {
            reason: "response did not contain any choices".to_owned(),
        })?
        .message
        .content;

    if content.trim().is_empty() {
        return Err(Error::ExtractionResponse {
            reason: "response content was empty".to_owned(),
        });
    }

    Ok(content)
}

#[async_trait]
impl ExtractionProvider for OpenAiExtractionProvider {
    #[tracing::instrument(level = "info", skip_all, name = "extract", fields(provider = self.provider, model = %self.model, memory_type = context.memory_type.as_prompt_label(), text_len = text.len()))]
    async fn extract(&self, text: &str, context: &ExtractionContext) -> Result<ExtractionResult> {
        if text.trim().is_empty() {
            return Err(Error::EmptyExtractionInput);
        }

        let content = chat_completion_json(
            &self.client,
            &self.endpoint,
            &self.api_key,
            self.provider,
            &self.model,
            "extract",
            &context.prompt(),
            format!(
                "memory_type: {}\ntext:\n{}",
                context.memory_type.as_prompt_label(),
                text
            ),
        )
        .await?;

        serde_json::from_str(&content).map_err(|err| Error::ExtractionResponse {
            reason: format!("response content was not valid extraction JSON: {err}"),
        })
    }
}

#[async_trait]
impl FactVerifier for OpenAiFactVerifier {
    async fn verify(&self, a: &str, b: &str) -> Result<FactJudgment> {
        if a.trim().is_empty() || b.trim().is_empty() {
            return Err(Error::EmptyExtractionInput);
        }

        let content = chat_completion_json(
            &self.client,
            &self.endpoint,
            &self.api_key,
            self.provider,
            &self.model,
            "verify",
            VERIFIER_PROMPT,
            format!("statement A:\n{a}\n\nstatement B:\n{b}"),
        )
        .await?;

        let parsed: VerdictResponse = serde_json::from_str(&content).map_err(|err| Error::ExtractionResponse {
            reason: format!("response content was not valid verdict JSON: {err}"),
        })?;

        Ok(FactJudgment::new(
            FactVerdict::from_label(&parsed.verdict),
            parsed.confidence,
        ))
    }
}

/// Builder for [`OpenAiEmbeddingProvider`].
#[derive(Clone, Debug)]
pub struct OpenAiEmbeddingProviderBuilder {
    api_key: String,
    model: String,
    dimensions: usize,
    base_url: String,
    timeout: Duration,
    batch_size: usize,
}

/// Builder for [`OpenAiExtractionProvider`].
#[derive(Clone, Debug)]
pub struct OpenAiExtractionProviderBuilder {
    api_key: String,
    model: String,
    base_url: String,
    timeout: Duration,
    provider: &'static str,
}

/// Builder for [`OpenAiFactVerifier`].
#[derive(Clone, Debug)]
pub struct OpenAiFactVerifierBuilder {
    api_key: String,
    model: String,
    base_url: String,
    timeout: Duration,
    provider: &'static str,
}

impl OpenAiEmbeddingProviderBuilder {
    /// Overrides the API base URL. Useful for testing or OpenAI-compatible endpoints.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Overrides the HTTP timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the internal request chunk size.
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Builds the provider.
    pub fn build(self) -> Result<OpenAiEmbeddingProvider> {
        if self.api_key.trim().is_empty() {
            return Err(Error::InvalidEmbeddingConfig {
                provider: PROVIDER,
                reason: "api key must not be empty".to_owned(),
            });
        }
        if self.model.trim().is_empty() {
            return Err(Error::InvalidEmbeddingConfig {
                provider: PROVIDER,
                reason: "model must not be empty".to_owned(),
            });
        }
        if self.dimensions == 0 {
            return Err(Error::InvalidEmbeddingConfig {
                provider: PROVIDER,
                reason: "dimensions must be greater than zero".to_owned(),
            });
        }
        if self.batch_size == 0 {
            return Err(Error::InvalidEmbeddingConfig {
                provider: PROVIDER,
                reason: "batch size must be greater than zero".to_owned(),
            });
        }

        let mut endpoint = Url::parse(&self.base_url).map_err(|err| Error::InvalidEmbeddingConfig {
            provider: PROVIDER,
            reason: format!("invalid base URL: {err}"),
        })?;
        endpoint = endpoint
            .join("v1/embeddings")
            .map_err(|err| Error::InvalidEmbeddingConfig {
                provider: PROVIDER,
                reason: format!("failed to derive embeddings endpoint: {err}"),
            })?;

        let client = Client::builder().timeout(self.timeout).build()?;

        Ok(OpenAiEmbeddingProvider {
            client,
            endpoint,
            api_key: self.api_key,
            model: self.model,
            dimensions: self.dimensions,
            batch_size: self.batch_size,
        })
    }
}

impl OpenAiExtractionProviderBuilder {
    /// Overrides the API base URL. Useful for testing or OpenAI-compatible endpoints.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Overrides the HTTP timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the provider label used for usage attribution and tracing.
    /// Defaults to `openai`; the OpenRouter arm sets `openrouter`.
    pub fn with_provider(mut self, provider: &'static str) -> Self {
        self.provider = provider;
        self
    }

    /// Builds the provider.
    pub fn build(self) -> Result<OpenAiExtractionProvider> {
        if self.api_key.trim().is_empty() {
            return Err(Error::InvalidExtractionConfig {
                reason: "api key must not be empty".to_owned(),
            });
        }
        if self.model.trim().is_empty() {
            return Err(Error::InvalidExtractionConfig {
                reason: "model must not be empty".to_owned(),
            });
        }

        let mut endpoint = Url::parse(&self.base_url).map_err(|err| Error::InvalidExtractionConfig {
            reason: format!("invalid base URL: {err}"),
        })?;
        endpoint = endpoint
            .join("v1/chat/completions")
            .map_err(|err| Error::InvalidExtractionConfig {
                reason: format!("failed to derive extraction endpoint: {err}"),
            })?;

        let client = Client::builder().timeout(self.timeout).build()?;

        Ok(OpenAiExtractionProvider {
            client,
            endpoint,
            api_key: self.api_key,
            model: self.model,
            provider: self.provider,
        })
    }
}

impl OpenAiFactVerifierBuilder {
    /// Overrides the API base URL. Useful for testing or OpenAI-compatible endpoints.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Overrides the HTTP timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the provider label used for usage attribution and tracing.
    /// Defaults to `openai`; the OpenRouter arm sets `openrouter`.
    pub fn with_provider(mut self, provider: &'static str) -> Self {
        self.provider = provider;
        self
    }

    /// Builds the verifier.
    pub fn build(self) -> Result<OpenAiFactVerifier> {
        if self.api_key.trim().is_empty() {
            return Err(Error::InvalidExtractionConfig {
                reason: "api key must not be empty".to_owned(),
            });
        }
        if self.model.trim().is_empty() {
            return Err(Error::InvalidExtractionConfig {
                reason: "model must not be empty".to_owned(),
            });
        }

        let mut endpoint = Url::parse(&self.base_url).map_err(|err| Error::InvalidExtractionConfig {
            reason: format!("invalid base URL: {err}"),
        })?;
        endpoint = endpoint
            .join("v1/chat/completions")
            .map_err(|err| Error::InvalidExtractionConfig {
                reason: format!("failed to derive verifier endpoint: {err}"),
            })?;

        let client = Client::builder().timeout(self.timeout).build()?;

        Ok(OpenAiFactVerifier {
            client,
            endpoint,
            api_key: self.api_key,
            model: self.model,
            provider: self.provider,
        })
    }
}

#[derive(Debug, Serialize)]
struct EmbeddingRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct EmbeddingResponse {
    data: Vec<EmbeddingItem>,
    #[serde(default)]
    usage: Option<OpenAiEmbeddingUsageDto>,
}

#[derive(Debug, Deserialize)]
struct EmbeddingItem {
    embedding: Vec<f32>,
    index: usize,
}

/// OpenAI embedding `usage` block. Embeddings produce no completion tokens, so
/// only `prompt_tokens` and `total_tokens` are reported.
#[derive(Debug, Default, Deserialize)]
struct OpenAiEmbeddingUsageDto {
    #[serde(default)]
    prompt_tokens: Option<u32>,
    #[serde(default)]
    total_tokens: Option<u32>,
}

impl From<&OpenAiEmbeddingUsageDto> for Usage {
    fn from(dto: &OpenAiEmbeddingUsageDto) -> Self {
        Self {
            prompt_tokens: dto.prompt_tokens,
            completion_tokens: None,
            total_tokens: dto.total_tokens,
            cached_prompt_tokens: None,
            reasoning_tokens: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiErrorEnvelope {
    error: OpenAiErrorPayload,
}

#[derive(Debug, Deserialize)]
struct OpenAiErrorPayload {
    message: String,
}

#[derive(Debug, Serialize)]
struct ChatCompletionRequest<'a> {
    model: &'a str,
    messages: Vec<ChatMessage>,
    response_format: JsonResponseFormat<'a>,
}

#[derive(Debug, Serialize)]
struct ChatMessage {
    role: &'static str,
    content: String,
}

#[derive(Debug, Serialize)]
struct JsonResponseFormat<'a> {
    #[serde(rename = "type")]
    format_type: &'a str,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<OpenAiChatUsageDto>,
}

/// OpenAI chat-completion `usage` block. Carries the tiered subsets needed for
/// dashboard-side pricing (`cached_tokens` and `reasoning_tokens`); audio and
/// Predicted-Outputs fields are intentionally not captured.
#[derive(Debug, Default, Deserialize)]
struct OpenAiChatUsageDto {
    #[serde(default)]
    prompt_tokens: Option<u32>,
    #[serde(default)]
    completion_tokens: Option<u32>,
    #[serde(default)]
    total_tokens: Option<u32>,
    #[serde(default)]
    prompt_tokens_details: Option<OpenAiChatPromptTokensDetails>,
    #[serde(default)]
    completion_tokens_details: Option<OpenAiChatCompletionTokensDetails>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenAiChatPromptTokensDetails {
    #[serde(default)]
    cached_tokens: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenAiChatCompletionTokensDetails {
    #[serde(default)]
    reasoning_tokens: Option<u32>,
}

impl From<&OpenAiChatUsageDto> for Usage {
    fn from(dto: &OpenAiChatUsageDto) -> Self {
        Self {
            prompt_tokens: dto.prompt_tokens,
            completion_tokens: dto.completion_tokens,
            total_tokens: dto.total_tokens,
            cached_prompt_tokens: dto.prompt_tokens_details.as_ref().and_then(|d| d.cached_tokens),
            reasoning_tokens: dto.completion_tokens_details.as_ref().and_then(|d| d.reasoning_tokens),
        }
    }
}

/// The judge's JSON verdict payload. A missing `verdict` parses to the empty
/// string (mapped to `Ambiguous`); a missing `confidence` defaults to `0.0`, the
/// most conservative value under the under-merge bias.
#[derive(Debug, Deserialize)]
struct VerdictResponse {
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    confidence: f64,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatCompletionMessage,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionMessage {
    content: String,
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use wiremock::matchers::{body_json_string, header, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::{
        OpenAiChatCompletionTokensDetails, OpenAiChatPromptTokensDetails, OpenAiChatUsageDto, OpenAiEmbeddingProvider,
        OpenAiEmbeddingUsageDto, OpenAiExtractionProvider, OpenAiFactVerifier,
    };
    use crate::Error;
    use crate::embedding::{EmbedKind, EmbedProgress, EmbeddingProvider};
    use crate::extraction::{
        Entity, ExtractionContext, ExtractionProvider, ExtractionResult, Fact, MemoryType, Relation,
    };
    use crate::usage::Usage;
    use crate::verifier::{FactVerdict, FactVerifier};

    #[tokio::test]
    async fn embeds_single_batch() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .and(header("authorization", "Bearer test-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    { "index": 0, "embedding": [0.1, 0.2, 0.3] },
                    { "index": 1, "embedding": [0.4, 0.5, 0.6] }
                ]
            })))
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let embeddings = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap();

        assert_eq!(embeddings, vec![vec![0.1, 0.2, 0.3], vec![0.4, 0.5, 0.6]]);
        assert_eq!(provider.model_id(), "text-embedding-3-small");
        assert_eq!(provider.dimensions(), 3);
    }

    #[tokio::test]
    async fn auto_chunks_and_preserves_order() {
        let server = MockServer::start().await;
        let request_bodies = Arc::new(Mutex::new(Vec::new()));
        let recorded_bodies = request_bodies.clone();

        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(move |request: &Request| {
                recorded_bodies
                    .lock()
                    .unwrap()
                    .push(String::from_utf8(request.body.clone()).unwrap());

                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let inputs = body["input"].as_array().unwrap();
                let mut data = Vec::new();
                for (idx, input) in inputs.iter().enumerate() {
                    let text = input.as_str().unwrap();
                    let scalar = text.trim_start_matches("text-").parse::<f32>().unwrap();
                    data.push(serde_json::json!({
                        "index": idx,
                        "embedding": [scalar, scalar + 0.5]
                    }));
                }

                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": data }))
            })
            .expect(2)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .with_batch_size(2)
            .build()
            .unwrap();

        let progress = Arc::new(Mutex::new(Vec::new()));
        let callback_progress = progress.clone();
        let callback = move |update: EmbedProgress| {
            callback_progress.lock().unwrap().push(update);
            ControlFlow::Continue(())
        };

        let embeddings = provider
            .embed(&["text-1", "text-2", "text-3"], EmbedKind::Document, Some(&callback))
            .await
            .unwrap();

        assert_eq!(embeddings, vec![vec![1.0, 1.5], vec![2.0, 2.5], vec![3.0, 3.5]]);
        assert_eq!(
            *progress.lock().unwrap(),
            vec![
                EmbedProgress { completed: 2, total: 3 },
                EmbedProgress { completed: 3, total: 3 }
            ]
        );
        assert_eq!(request_bodies.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn cancellation_stops_after_completed_chunk() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    { "index": 0, "embedding": [0.1, 0.2] },
                    { "index": 1, "embedding": [0.3, 0.4] }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .with_batch_size(2)
            .build()
            .unwrap();

        let callback = |_update: EmbedProgress| ControlFlow::Break(());
        let error = provider
            .embed(&["text-1", "text-2", "text-3"], EmbedKind::Document, Some(&callback))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::Cancelled));
    }

    #[tokio::test]
    async fn reports_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": { "message": "invalid API key" }
            })))
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("bad-key", "text-embedding-3-small", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "OpenAI",
                status: 401,
                message
            } if message == "invalid API key"
        ));
    }

    #[tokio::test]
    async fn rejects_malformed_payloads() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .and(body_json_string(
                serde_json::json!({
                    "model": "text-embedding-3-small",
                    "input": ["alpha"],
                    "dimensions": 3
                })
                .to_string(),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    { "index": 0, "embedding": [0.1, 0.2] }
                ]
            })))
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 3)
            .with_base_url(server.uri())
            .with_timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(error, Error::EmbeddingResponse { provider: "OpenAI", .. }));
    }

    /// An OpenRouter-backed provider is this same client with a base-URL
    /// override, so the configured `dimensions` is validated against the
    /// response width. A model returning a width other than the locked value
    /// must fail loudly rather than silently corrupt the vector space. The
    /// response returns the right embedding *count* (one per input) to isolate
    /// the dimension check from the count and index checks.
    #[tokio::test]
    async fn openrouter_config_rejects_dimension_mismatch() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    { "index": 0, "embedding": [0.1, 0.2] }
                ]
            })))
            .mount(&server)
            .await;

        // Built exactly as the OpenRouter serve arm builds it: the OpenAI
        // client with a base-URL override (the mock stands in for OpenRouter).
        let provider = OpenAiEmbeddingProvider::builder("test-key", "google/gemini-embedding-001", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingResponse { provider: "OpenAI", reason }
                if reason.contains("did not match configured dimensions")
        ));
    }

    #[tokio::test]
    async fn extracts_structured_json() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(header("authorization", "Bearer test-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "{\"facts\":[{\"text\":\"Rust is used\"}],\"entities\":[{\"name\":\"Rust\",\"entity_type\":\"language\"}],\"relations\":[{\"source\":\"Rust\",\"target\":\"used\",\"relation_type\":\"describes\"}]}"
                    }
                }]
            })))
            .mount(&server)
            .await;

        let provider = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let result = provider
            .extract("Rust is used", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap();

        assert_eq!(
            result,
            ExtractionResult {
                facts: vec![Fact {
                    text: "Rust is used".to_owned()
                }],
                entities: vec![Entity {
                    name: "Rust".to_owned(),
                    entity_type: "language".to_owned()
                }],
                relations: vec![Relation {
                    source: "Rust".to_owned(),
                    target: "used".to_owned(),
                    relation_type: "describes".to_owned()
                }],
            }
        );
    }

    #[tokio::test]
    async fn extraction_reports_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": { "message": "rate limited" }
            })))
            .mount(&server)
            .await;

        let provider = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider
            .extract("Rust is used", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            Error::ExtractionApi {
                status: 429,
                message
            } if message == "rate limited"
        ));
    }

    #[tokio::test]
    async fn extraction_rejects_malformed_json_payload() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{
                    "message": {
                        "content": "{\"facts\":[{\"text\":\"ok\"}],\"entities\":\"bad\",\"relations\":[]}"
                    }
                }]
            })))
            .mount(&server)
            .await;

        let provider = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .with_timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let error = provider
            .extract("Rust is used", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::ExtractionResponse { .. }));
    }

    #[tokio::test]
    async fn extraction_rejects_empty_input() {
        let provider = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .build()
            .unwrap();

        let error = provider
            .extract("   ", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::EmptyExtractionInput));
    }

    #[test]
    fn extraction_builder_rejects_invalid_configuration() {
        let error = OpenAiExtractionProvider::builder("", "gpt-4o-mini")
            .build()
            .unwrap_err();
        assert!(matches!(error, Error::InvalidExtractionConfig { .. }));

        let error = OpenAiExtractionProvider::builder("test-key", "").build().unwrap_err();
        assert!(matches!(error, Error::InvalidExtractionConfig { .. }));

        let error = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .with_base_url("://not-a-url")
            .build()
            .unwrap_err();
        assert!(matches!(error, Error::InvalidExtractionConfig { .. }));
    }

    async fn verifier_returning(verdict: &str, confidence: f64) -> (MockServer, OpenAiFactVerifier) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .and(header("authorization", "Bearer test-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{
                    "message": {
                        "content": serde_json::json!({ "verdict": verdict, "confidence": confidence }).to_string()
                    }
                }]
            })))
            .mount(&server)
            .await;
        let verifier = OpenAiFactVerifier::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();
        (server, verifier)
    }

    #[tokio::test]
    async fn verifies_same_verdict_with_confidence() {
        let (_server, verifier) = verifier_returning("same", 0.92).await;
        let judgment = verifier
            .verify("Postgres uses MVCC", "Postgres handles concurrency with MVCC")
            .await
            .unwrap();
        assert_eq!(judgment.verdict, FactVerdict::Same);
        assert_eq!(judgment.confidence, 0.92);
    }

    #[tokio::test]
    async fn verifies_contradiction_verdict() {
        let (_server, verifier) = verifier_returning("contradiction", 0.8).await;
        let judgment = verifier.verify("X is deprecated", "X is not deprecated").await.unwrap();
        assert_eq!(judgment.verdict, FactVerdict::Contradiction);
    }

    #[tokio::test]
    async fn unknown_verdict_label_maps_to_ambiguous() {
        let (_server, verifier) = verifier_returning("maybe-same", 0.5).await;
        let judgment = verifier.verify("a", "b").await.unwrap();
        assert_eq!(judgment.verdict, FactVerdict::Ambiguous);
    }

    #[tokio::test]
    async fn out_of_range_confidence_is_clamped() {
        let (_server, verifier) = verifier_returning("same", 1.7).await;
        let judgment = verifier.verify("a", "b").await.unwrap();
        assert_eq!(judgment.confidence, 1.0);
    }

    #[tokio::test]
    async fn verifier_rejects_empty_input() {
        let verifier = OpenAiFactVerifier::builder("test-key", "gpt-4o-mini").build().unwrap();
        let error = verifier.verify("   ", "something").await.unwrap_err();
        assert!(matches!(error, Error::EmptyExtractionInput));
    }

    #[tokio::test]
    async fn verifier_rejects_malformed_json_payload() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{ "message": { "content": "not json" } }]
            })))
            .mount(&server)
            .await;
        let verifier = OpenAiFactVerifier::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();
        let error = verifier.verify("a", "b").await.unwrap_err();
        assert!(matches!(error, Error::ExtractionResponse { .. }));
    }

    #[tokio::test]
    async fn verifier_reports_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "error": { "message": "rate limited" }
            })))
            .mount(&server)
            .await;
        let verifier = OpenAiFactVerifier::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();
        let error = verifier.verify("a", "b").await.unwrap_err();
        assert!(matches!(error, Error::ExtractionApi { status: 429, .. }));
    }

    #[test]
    fn embedding_usage_dto_maps_to_usage() {
        let dto = OpenAiEmbeddingUsageDto {
            prompt_tokens: Some(120),
            total_tokens: Some(120),
        };
        let usage = Usage::from(&dto);
        assert_eq!(
            usage,
            Usage {
                prompt_tokens: Some(120),
                completion_tokens: None,
                total_tokens: Some(120),
                cached_prompt_tokens: None,
                reasoning_tokens: None,
            }
        );
    }

    #[test]
    fn embedding_usage_dto_preserves_missing_fields_as_none() {
        let dto = OpenAiEmbeddingUsageDto::default();
        assert_eq!(Usage::from(&dto), Usage::EMPTY);
    }

    #[test]
    fn chat_usage_dto_flattens_tiered_subsets() {
        let dto = OpenAiChatUsageDto {
            prompt_tokens: Some(500),
            completion_tokens: Some(80),
            total_tokens: Some(580),
            prompt_tokens_details: Some(OpenAiChatPromptTokensDetails {
                cached_tokens: Some(384),
            }),
            completion_tokens_details: Some(OpenAiChatCompletionTokensDetails {
                reasoning_tokens: Some(32),
            }),
        };
        let usage = Usage::from(&dto);
        assert_eq!(
            usage,
            Usage {
                prompt_tokens: Some(500),
                completion_tokens: Some(80),
                total_tokens: Some(580),
                cached_prompt_tokens: Some(384),
                reasoning_tokens: Some(32),
            }
        );
    }

    #[test]
    fn chat_usage_dto_missing_details_keeps_subsets_none() {
        let dto = OpenAiChatUsageDto {
            prompt_tokens: Some(10),
            completion_tokens: Some(5),
            total_tokens: Some(15),
            prompt_tokens_details: None,
            completion_tokens_details: None,
        };
        let usage = Usage::from(&dto);
        assert_eq!(usage.cached_prompt_tokens, None);
        assert_eq!(usage.reasoning_tokens, None);
    }

    #[tokio::test]
    async fn embedding_response_captures_usage_field() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2, 0.3] }],
                "usage": { "prompt_tokens": 4, "total_tokens": 4 }
            })))
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
    }

    #[tokio::test]
    async fn embed_emits_usage_event_with_prompt_and_total() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2, 0.3] }],
                "usage": { "prompt_tokens": 4, "total_tokens": 4 }
            })))
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("openai"));
        assert_eq!(event.str("model"), Some("text-embedding-3-small"));
        assert_eq!(event.str("operation"), Some("embed"));
        assert_eq!(event.u64("prompt_tokens"), Some(4));
        assert_eq!(event.u64("total_tokens"), Some(4));
        assert!(!event.has("completion_tokens"));
        assert!(!event.has("cached_prompt_tokens"));
        assert!(!event.has("reasoning_tokens"));
    }

    #[tokio::test]
    async fn extract_emits_usage_event_with_tiered_subsets() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{ "message": { "content": "{\"facts\":[],\"entities\":[],\"relations\":[]}" } }],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 20,
                    "total_tokens": 120,
                    "prompt_tokens_details": { "cached_tokens": 64 },
                    "completion_tokens_details": { "reasoning_tokens": 8 }
                }
            })))
            .mount(&server)
            .await;

        let provider = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            provider
                .extract("anything", &ExtractionContext::new(MemoryType::Semantic))
                .await
                .unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("openai"));
        assert_eq!(event.str("model"), Some("gpt-4o-mini"));
        assert_eq!(event.str("operation"), Some("extract"));
        assert_eq!(event.u64("prompt_tokens"), Some(100));
        assert_eq!(event.u64("completion_tokens"), Some(20));
        assert_eq!(event.u64("total_tokens"), Some(120));
        assert_eq!(event.u64("cached_prompt_tokens"), Some(64));
        assert_eq!(event.u64("reasoning_tokens"), Some(8));
    }

    #[tokio::test]
    async fn verify_emits_usage_event_with_verify_operation() {
        let (_server, verifier) = verifier_returning("same", 0.9).await;

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            verifier.verify("a", "b").await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("openai"));
        assert_eq!(event.str("model"), Some("gpt-4o-mini"));
        assert_eq!(event.str("operation"), Some("verify"));
        // The shared verifier mock omits the `usage` block entirely, so every
        // token field stays absent.
        assert!(!event.has("prompt_tokens"));
        assert!(!event.has("completion_tokens"));
        assert!(!event.has("total_tokens"));
        assert!(!event.has("cached_prompt_tokens"));
        assert!(!event.has("reasoning_tokens"));
    }

    #[tokio::test]
    async fn extract_with_openrouter_label_attributes_usage() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{ "message": { "content": "{\"facts\":[],\"entities\":[],\"relations\":[]}" } }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12 }
            })))
            .mount(&server)
            .await;

        // The OpenRouter serve arm builds this same client with a base-URL
        // override and the `openrouter` provider label.
        let provider = OpenAiExtractionProvider::builder("test-key", "openai/gpt-5-mini")
            .with_base_url(server.uri())
            .with_provider(crate::usage::PROVIDER_OPENROUTER)
            .build()
            .unwrap();

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            provider
                .extract("anything", &ExtractionContext::new(MemoryType::Semantic))
                .await
                .unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("openrouter"));
        assert_eq!(event.str("model"), Some("openai/gpt-5-mini"));
        assert_eq!(event.str("operation"), Some("extract"));
    }

    /// The serve `openrouter` extraction arm builds this exact chain. Assert it
    /// derives the OpenRouter chat endpoint and carries the `openrouter` usage
    /// label, so a base-URL or label regression in the arm is caught here.
    #[test]
    fn openrouter_builder_derives_base_url_and_label() {
        let provider = OpenAiExtractionProvider::builder("test-key", "openai/gpt-5-mini")
            .with_base_url("https://openrouter.ai/api/v1")
            .with_provider(crate::usage::PROVIDER_OPENROUTER)
            .build()
            .unwrap();

        assert_eq!(
            provider.endpoint.as_str(),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert_eq!(provider.provider, crate::usage::PROVIDER_OPENROUTER);
    }

    /// The serve `openrouter` fact-verifier arm builds this exact chain. Assert
    /// it derives the OpenRouter chat endpoint and carries the `openrouter`
    /// usage label, so a base-URL or label regression in the arm is caught here.
    #[test]
    fn openrouter_verifier_builder_derives_base_url_and_label() {
        let verifier = OpenAiFactVerifier::builder("test-key", "openai/gpt-5-mini")
            .with_base_url("https://openrouter.ai/api/v1")
            .with_provider(crate::usage::PROVIDER_OPENROUTER)
            .build()
            .unwrap();

        assert_eq!(
            verifier.endpoint.as_str(),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert_eq!(verifier.provider, crate::usage::PROVIDER_OPENROUTER);
    }

    /// An OpenRouter model that ignores JSON mode and returns non-JSON must fail
    /// loudly with `Error::ExtractionResponse`, never silently ingest garbage.
    #[tokio::test]
    async fn openrouter_extraction_rejects_non_json_response() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{ "message": { "content": "not json" } }]
            })))
            .mount(&server)
            .await;

        let provider = OpenAiExtractionProvider::builder("test-key", "openai/gpt-5-mini")
            .with_base_url(server.uri())
            .with_provider(crate::usage::PROVIDER_OPENROUTER)
            .with_timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        let error = provider
            .extract("Rust is used", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::ExtractionResponse { .. }));
    }

    #[tokio::test]
    async fn verify_with_openrouter_label_attributes_usage() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{
                    "message": {
                        "content": serde_json::json!({ "verdict": "same", "confidence": 0.9 }).to_string()
                    }
                }],
                "usage": { "prompt_tokens": 8, "completion_tokens": 1, "total_tokens": 9 }
            })))
            .mount(&server)
            .await;

        let verifier = OpenAiFactVerifier::builder("test-key", "openai/gpt-5-mini")
            .with_base_url(server.uri())
            .with_provider(crate::usage::PROVIDER_OPENROUTER)
            .build()
            .unwrap();

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            verifier.verify("a", "b").await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("openrouter"));
        assert_eq!(event.str("model"), Some("openai/gpt-5-mini"));
        assert_eq!(event.str("operation"), Some("verify"));
    }

    #[tokio::test]
    async fn chat_response_captures_usage_field() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{ "message": { "content": "{\"facts\":[],\"entities\":[],\"relations\":[]}" } }],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 20,
                    "total_tokens": 120,
                    "prompt_tokens_details": { "cached_tokens": 64 },
                    "completion_tokens_details": { "reasoning_tokens": 8 }
                }
            })))
            .mount(&server)
            .await;

        let provider = OpenAiExtractionProvider::builder("test-key", "gpt-4o-mini")
            .with_base_url(server.uri())
            .build()
            .unwrap();

        provider
            .extract(
                "anything",
                &crate::extraction::ExtractionContext::new(crate::extraction::MemoryType::Semantic),
            )
            .await
            .unwrap();
    }
}
