use std::ops::ControlFlow;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};

use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::usage::Usage;
use crate::{Error, Result};

const PROVIDER: &str = "Voyage";
const DEFAULT_EMBEDDING_BATCH_SIZE: usize = 128;
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Voyage embedding provider, used as the Anthropic-recommended embedding path.
#[derive(Clone, Debug)]
pub struct VoyageEmbeddingProvider {
    client: Client,
    endpoint: Url,
    api_key: String,
    model: String,
    dimensions: usize,
    batch_size: usize,
}

impl VoyageEmbeddingProvider {
    /// Creates a provider using the default Voyage API base URL.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>, dimensions: usize) -> Result<Self> {
        Self::builder(api_key, model, dimensions).build()
    }

    /// Creates a configurable builder for the provider.
    pub fn builder(
        api_key: impl Into<String>,
        model: impl Into<String>,
        dimensions: usize,
    ) -> VoyageEmbeddingProviderBuilder {
        VoyageEmbeddingProviderBuilder {
            api_key: api_key.into(),
            model: model.into(),
            dimensions,
            base_url: "https://api.voyageai.com".to_owned(),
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
                .json::<VoyageErrorEnvelope>()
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
        crate::usage::emit_usage(crate::usage::PROVIDER_VOYAGE, &self.model, "embed", usage);
        normalize_embeddings(texts.len(), self.dimensions, payload.data)
    }
}

#[async_trait]
impl EmbeddingProvider for VoyageEmbeddingProvider {
    #[tracing::instrument(level = "info", skip_all, name = "embed", fields(provider = "voyage", model = %self.model, count = texts.len()))]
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
impl BatchedEmbeddingProvider for VoyageEmbeddingProvider {
    async fn embed_batch(&self, texts: &[&str], _kind: EmbedKind) -> Result<Vec<Vec<f32>>> {
        self.embed_chunk(texts).await
    }

    fn max_batch_size(&self) -> usize {
        self.batch_size
    }
}

/// Builder for [`VoyageEmbeddingProvider`].
#[derive(Clone, Debug)]
pub struct VoyageEmbeddingProviderBuilder {
    api_key: String,
    model: String,
    dimensions: usize,
    base_url: String,
    timeout: Duration,
    batch_size: usize,
}

impl VoyageEmbeddingProviderBuilder {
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
    pub fn build(self) -> Result<VoyageEmbeddingProvider> {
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

        Ok(VoyageEmbeddingProvider {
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

fn normalize_embeddings(expected: usize, dimensions: usize, data: Vec<EmbeddingItem>) -> Result<Vec<Vec<f32>>> {
    if data.len() != expected {
        return Err(Error::EmbeddingResponse {
            provider: PROVIDER,
            reason: format!("response contained {} embeddings for {expected} inputs", data.len()),
        });
    }

    let mut embeddings = vec![Vec::new(); expected];
    for (position, item) in data.into_iter().enumerate() {
        let index = item.index.unwrap_or(position);
        if index >= expected {
            return Err(Error::EmbeddingResponse {
                provider: PROVIDER,
                reason: format!("response index {index} out of bounds for {expected} inputs"),
            });
        }
        if item.embedding.len() != dimensions {
            return Err(Error::EmbeddingResponse {
                provider: PROVIDER,
                reason: format!(
                    "response dimensions {} did not match configured dimensions {dimensions}",
                    item.embedding.len()
                ),
            });
        }
        embeddings[index] = item.embedding;
    }

    if embeddings.iter().any(Vec::is_empty) {
        return Err(Error::EmbeddingResponse {
            provider: PROVIDER,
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
    usage: Option<VoyageUsageDto>,
}

#[derive(Debug, Deserialize)]
struct EmbeddingItem {
    embedding: Vec<f32>,
    index: Option<usize>,
}

/// Voyage `usage` block. The Voyage embeddings API reports only
/// `total_tokens`; prompt and completion subtotals are unavailable.
#[derive(Debug, Default, Deserialize)]
struct VoyageUsageDto {
    #[serde(default)]
    total_tokens: Option<u32>,
}

impl From<&VoyageUsageDto> for Usage {
    fn from(dto: &VoyageUsageDto) -> Self {
        Self {
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: dto.total_tokens,
            cached_prompt_tokens: None,
            reasoning_tokens: None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct VoyageErrorEnvelope {
    detail: Option<String>,
    message: Option<String>,
    error: Option<VoyageErrorPayload>,
}

impl VoyageErrorEnvelope {
    fn message(self) -> Option<String> {
        self.detail
            .or(self.message)
            .or_else(|| self.error.map(|error| error.message))
    }
}

#[derive(Debug, Deserialize)]
struct VoyageErrorPayload {
    message: String,
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::{Arc, Mutex};

    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::{VoyageEmbeddingProvider, VoyageUsageDto};
    use crate::Error;
    use crate::embedding::{EmbedKind, EmbedProgress, EmbeddingProvider};
    use crate::usage::Usage;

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

        let provider = VoyageEmbeddingProvider::builder("test-key", "voyage-3", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let embeddings = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap();

        assert_eq!(embeddings, vec![vec![0.1, 0.2, 0.3], vec![0.4, 0.5, 0.6]]);
        assert_eq!(provider.model_id(), "voyage-3");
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

        let provider = VoyageEmbeddingProvider::builder("test-key", "voyage-3", 2)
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
                "data": [{ "embedding": [0.1, 0.2] }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = VoyageEmbeddingProvider::builder("test-key", "voyage-3", 2)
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
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "detail": "invalid API key"
            })))
            .mount(&server)
            .await;

        let provider = VoyageEmbeddingProvider::builder("bad-key", "voyage-3", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "Voyage",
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
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1] }]
            })))
            .mount(&server)
            .await;

        let provider = VoyageEmbeddingProvider::builder("test-key", "voyage-3", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(error, Error::EmbeddingResponse { provider: "Voyage", .. }));
    }

    #[test]
    fn usage_dto_maps_only_total_tokens() {
        let dto = VoyageUsageDto { total_tokens: Some(42) };
        let usage = Usage::from(&dto);
        assert_eq!(
            usage,
            Usage {
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: Some(42),
                cached_prompt_tokens: None,
                reasoning_tokens: None,
            }
        );
    }

    #[test]
    fn usage_dto_preserves_missing_total_as_none() {
        let dto = VoyageUsageDto::default();
        assert_eq!(Usage::from(&dto), Usage::EMPTY);
    }

    #[tokio::test]
    async fn response_captures_usage_field() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }],
                "usage": { "total_tokens": 5 }
            })))
            .mount(&server)
            .await;

        let provider = VoyageEmbeddingProvider::builder("test-key", "voyage-3", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
    }

    #[tokio::test]
    async fn embed_emits_usage_event_with_only_total_tokens() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }],
                "usage": { "total_tokens": 5 }
            })))
            .mount(&server)
            .await;

        let provider = VoyageEmbeddingProvider::builder("test-key", "voyage-3", 2)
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
        assert_eq!(event.str("provider"), Some("voyage"));
        assert_eq!(event.str("model"), Some("voyage-3"));
        assert_eq!(event.str("operation"), Some("embed"));
        assert_eq!(event.u64("total_tokens"), Some(5));
        assert!(!event.has("prompt_tokens"));
        assert!(!event.has("completion_tokens"));
        assert!(!event.has("cached_prompt_tokens"));
        assert!(!event.has("reasoning_tokens"));
    }
}
