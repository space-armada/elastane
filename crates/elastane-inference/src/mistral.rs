use std::ops::ControlFlow;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};

use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::usage::Usage;
use crate::{Error, Result};

const PROVIDER: &str = "Mistral";
const DEFAULT_EMBEDDING_BATCH_SIZE: usize = 128;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Mistral embedding provider with provider-aware internal chunking.
#[derive(Clone, Debug)]
pub struct MistralEmbeddingProvider {
    client: Client,
    endpoint: Url,
    api_key: String,
    model: String,
    dimensions: usize,
    batch_size: usize,
}

impl MistralEmbeddingProvider {
    /// Creates a provider using the default Mistral API base URL.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>, dimensions: usize) -> Result<Self> {
        Self::builder(api_key, model, dimensions).build()
    }

    /// Creates a configurable builder for the provider.
    pub fn builder(
        api_key: impl Into<String>,
        model: impl Into<String>,
        dimensions: usize,
    ) -> MistralEmbeddingProviderBuilder {
        MistralEmbeddingProviderBuilder {
            api_key: api_key.into(),
            model: model.into(),
            dimensions,
            base_url: "https://api.mistral.ai".to_owned(),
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
            })
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let message = response
                .json::<MistralErrorEnvelope>()
                .await
                .ok()
                .and_then(|payload| payload.message())
                .unwrap_or_else(|| status.canonical_reason().unwrap_or("unknown API error").to_owned());
            return Err(Error::EmbeddingApi {
                provider: PROVIDER,
                status: status.as_u16(),
                message,
            });
        }

        let payload: EmbeddingResponse = response.json().await?;
        let usage = payload.usage.as_ref().map(Usage::from).unwrap_or(Usage::EMPTY);
        crate::usage::emit_usage(crate::usage::PROVIDER_MISTRAL, &self.model, "embed", usage);
        normalize_indexed_embeddings(PROVIDER, texts.len(), self.dimensions, payload.data)
    }
}

#[async_trait]
impl EmbeddingProvider for MistralEmbeddingProvider {
    #[tracing::instrument(level = "info", skip_all, name = "embed", fields(provider = "mistral", model = %self.model, count = texts.len()))]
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
impl BatchedEmbeddingProvider for MistralEmbeddingProvider {
    async fn embed_batch(&self, texts: &[&str], _kind: EmbedKind) -> Result<Vec<Vec<f32>>> {
        self.embed_chunk(texts).await
    }

    fn max_batch_size(&self) -> usize {
        self.batch_size
    }
}

/// Builder for [`MistralEmbeddingProvider`].
#[derive(Clone, Debug)]
pub struct MistralEmbeddingProviderBuilder {
    api_key: String,
    model: String,
    dimensions: usize,
    base_url: String,
    timeout: Duration,
    batch_size: usize,
}

impl MistralEmbeddingProviderBuilder {
    /// Overrides the API base URL. Useful for testing.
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
    pub fn build(self) -> Result<MistralEmbeddingProvider> {
        if self.api_key.trim().is_empty() {
            return invalid_config("api key must not be empty");
        }
        if self.model.trim().is_empty() {
            return invalid_config("model must not be empty");
        }
        if self.dimensions == 0 {
            return invalid_config("dimensions must be greater than zero");
        }
        if self.batch_size == 0 {
            return invalid_config("batch size must be greater than zero");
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

        Ok(MistralEmbeddingProvider {
            client,
            endpoint,
            api_key: self.api_key,
            model: self.model,
            dimensions: self.dimensions,
            batch_size: self.batch_size,
        })
    }
}

fn invalid_config<T>(reason: impl Into<String>) -> Result<T> {
    Err(Error::InvalidEmbeddingConfig {
        provider: PROVIDER,
        reason: reason.into(),
    })
}

fn normalize_indexed_embeddings(
    provider: &'static str,
    expected: usize,
    dimensions: usize,
    data: Vec<EmbeddingItem>,
) -> Result<Vec<Vec<f32>>> {
    if data.len() != expected {
        return Err(Error::EmbeddingResponse {
            provider,
            reason: format!("response contained {} embeddings for {expected} inputs", data.len()),
        });
    }

    let mut embeddings = vec![Vec::new(); expected];
    for item in data {
        if item.index >= expected {
            return Err(Error::EmbeddingResponse {
                provider,
                reason: format!("response index {} out of bounds for {expected} inputs", item.index),
            });
        }
        if item.embedding.len() != dimensions {
            return Err(Error::EmbeddingResponse {
                provider,
                reason: format!(
                    "response dimensions {} did not match configured dimensions {dimensions}",
                    item.embedding.len()
                ),
            });
        }
        embeddings[item.index] = item.embedding;
    }

    if embeddings.iter().any(Vec::is_empty) {
        return Err(Error::EmbeddingResponse {
            provider,
            reason: "response omitted one or more embeddings".to_owned(),
        });
    }

    Ok(embeddings)
}

#[derive(Debug, Serialize)]
struct EmbeddingRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
}

#[derive(Debug, Deserialize)]
struct EmbeddingResponse {
    data: Vec<EmbeddingItem>,
    #[serde(default)]
    usage: Option<MistralUsageDto>,
}

#[derive(Debug, Deserialize)]
struct EmbeddingItem {
    embedding: Vec<f32>,
    index: usize,
}

/// Mistral `usage` block. The embeddings endpoint reports all three counts;
/// `completion_tokens` is reported as literal `0` on this path and is captured
/// as-is (`Some(0)`) — a literal zero from the provider is not collapsed to
/// `None`, which is reserved for "field not reported".
#[derive(Debug, Default, Deserialize)]
struct MistralUsageDto {
    #[serde(default)]
    prompt_tokens: Option<u32>,
    #[serde(default)]
    completion_tokens: Option<u32>,
    #[serde(default)]
    total_tokens: Option<u32>,
}

impl From<&MistralUsageDto> for Usage {
    fn from(dto: &MistralUsageDto) -> Self {
        Self {
            prompt_tokens: dto.prompt_tokens,
            completion_tokens: dto.completion_tokens,
            total_tokens: dto.total_tokens,
            cached_prompt_tokens: None,
            reasoning_tokens: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct MistralErrorEnvelope {
    message: Option<String>,
    error: Option<MistralErrorPayload>,
}

impl MistralErrorEnvelope {
    fn message(self) -> Option<String> {
        self.message.or_else(|| self.error.map(|error| error.message))
    }
}

#[derive(Debug, Deserialize)]
struct MistralErrorPayload {
    message: String,
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::{Arc, Mutex};

    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::{MistralEmbeddingProvider, MistralUsageDto};
    use crate::embedding::{EmbedKind, EmbedProgress, EmbeddingProvider};
    use crate::usage::Usage;
    use crate::{Error, RateLimitConfig, RateLimited};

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

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let embeddings = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap();

        assert_eq!(embeddings, vec![vec![0.1, 0.2, 0.3], vec![0.4, 0.5, 0.6]]);
        assert_eq!(provider.model_id(), "mistral-embed");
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
                let data = inputs
                    .iter()
                    .enumerate()
                    .map(|(idx, input)| {
                        let scalar = input
                            .as_str()
                            .unwrap()
                            .trim_start_matches("text-")
                            .parse::<f32>()
                            .unwrap();
                        serde_json::json!({ "index": idx, "embedding": [scalar, scalar + 0.5] })
                    })
                    .collect::<Vec<_>>();

                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": data }))
            })
            .expect(2)
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 2)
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
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 2)
            .with_base_url(server.uri())
            .with_batch_size(1)
            .build()
            .unwrap();

        let callback = |_update: EmbedProgress| ControlFlow::Break(());
        let error = provider
            .embed(&["text-1", "text-2"], EmbedKind::Document, Some(&callback))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::Cancelled));
    }

    #[tokio::test]
    async fn reports_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(429).set_body_json(serde_json::json!({
                "message": "rate limited"
            })))
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("bad-key", "mistral-embed", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "Mistral",
                status: 429,
                message
            } if message == "rate limited"
        ));
    }

    #[tokio::test]
    async fn rejects_malformed_payloads() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1] }]
            })))
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingResponse {
                provider: "Mistral",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn rate_limited_wrapper_retries_mistral_errors() {
        let server = MockServer::start().await;
        let attempts = Arc::new(Mutex::new(0usize));
        let seen_attempts = attempts.clone();

        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(move |_request: &Request| {
                let mut attempt = seen_attempts.lock().unwrap();
                *attempt += 1;
                if *attempt == 1 {
                    ResponseTemplate::new(503).set_body_json(serde_json::json!({ "message": "unavailable" }))
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "data": [{ "index": 0, "embedding": [0.1, 0.2] }]
                    }))
                }
            })
            .expect(2)
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 2)
            .with_base_url(server.uri())
            .with_batch_size(1)
            .build()
            .unwrap();
        let wrapper = RateLimited::with_test_window(
            crate::usage::PROVIDER_MISTRAL,
            provider,
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 1,
                initial_backoff: std::time::Duration::from_millis(1),
                max_backoff: std::time::Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            std::time::Duration::from_millis(10),
        )
        .unwrap();

        let embeddings = wrapper.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        assert_eq!(embeddings, vec![vec![0.1, 0.2]]);
    }

    #[test]
    fn usage_dto_maps_all_three_fields() {
        let dto = MistralUsageDto {
            prompt_tokens: Some(11),
            completion_tokens: Some(0),
            total_tokens: Some(11),
        };
        let usage = Usage::from(&dto);
        assert_eq!(
            usage,
            Usage {
                prompt_tokens: Some(11),
                completion_tokens: Some(0),
                total_tokens: Some(11),
                cached_prompt_tokens: None,
                reasoning_tokens: None,
            }
        );
    }

    #[test]
    fn usage_dto_preserves_provider_reported_zero() {
        let dto = MistralUsageDto {
            prompt_tokens: Some(7),
            completion_tokens: Some(0),
            total_tokens: Some(7),
        };
        let usage = Usage::from(&dto);
        assert_eq!(usage.completion_tokens, Some(0));
    }

    #[test]
    fn usage_dto_missing_fields_stay_none() {
        let dto = MistralUsageDto::default();
        assert_eq!(Usage::from(&dto), Usage::EMPTY);
    }

    #[tokio::test]
    async fn response_captures_usage_field() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }],
                "usage": { "prompt_tokens": 4, "completion_tokens": 0, "total_tokens": 4 }
            })))
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
    }

    #[tokio::test]
    async fn embed_emits_usage_event_with_reported_zero_completion() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }],
                "usage": { "prompt_tokens": 4, "completion_tokens": 0, "total_tokens": 4 }
            })))
            .mount(&server)
            .await;

        let provider = MistralEmbeddingProvider::builder("test-key", "mistral-embed", 2)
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
        assert_eq!(event.str("provider"), Some("mistral"));
        assert_eq!(event.str("model"), Some("mistral-embed"));
        assert_eq!(event.str("operation"), Some("embed"));
        assert_eq!(event.u64("prompt_tokens"), Some(4));
        assert_eq!(event.u64("completion_tokens"), Some(0));
        assert_eq!(event.u64("total_tokens"), Some(4));
        assert!(!event.has("cached_prompt_tokens"));
        assert!(!event.has("reasoning_tokens"));
    }
}
