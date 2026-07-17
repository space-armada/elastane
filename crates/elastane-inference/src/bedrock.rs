use std::ops::ControlFlow;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::usage::Usage;
use crate::{Error, Result};

const PROVIDER: &str = "Bedrock";
const DEFAULT_EMBEDDING_BATCH_SIZE: usize = 1;

type DynBedrockInvoker = dyn BedrockInvoker + Send + Sync;

#[async_trait]
trait BedrockInvoker {
    async fn invoke(&self, model_id: &str, body: Vec<u8>) -> Result<Vec<u8>>;
}

#[async_trait]
impl BedrockInvoker for aws_sdk_bedrockruntime::Client {
    async fn invoke(&self, model_id: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let output = self
            .invoke_model()
            .model_id(model_id)
            .content_type("application/json")
            .accept("application/json")
            .body(aws_sdk_bedrockruntime::primitives::Blob::new(body))
            .send()
            .await
            .map_err(|err| Error::EmbeddingApi {
                provider: PROVIDER,
                // The high-level AWS SDK error hides service-specific status behind
                // generic types; keep retry behavior conservative for transport/service failures.
                status: 500,
                message: err.to_string(),
            })?;

        Ok(output.body().as_ref().to_vec())
    }
}

/// AWS Bedrock embedding provider for Titan-compatible text embedding models.
#[derive(Clone)]
pub struct BedrockEmbeddingProvider {
    invoker: Arc<DynBedrockInvoker>,
    model: String,
    dimensions: usize,
    batch_size: usize,
    region: Option<String>,
}

impl BedrockEmbeddingProvider {
    /// Creates a provider from caller-supplied AWS SDK configuration.
    pub fn new(
        config: &aws_types::SdkConfig,
        model: impl Into<String>,
        dimensions: usize,
    ) -> Result<BedrockEmbeddingProvider> {
        Self::builder(config, model, dimensions).build()
    }

    /// Creates a configurable builder from caller-supplied AWS SDK configuration.
    pub fn builder(
        config: &aws_types::SdkConfig,
        model: impl Into<String>,
        dimensions: usize,
    ) -> BedrockEmbeddingProviderBuilder {
        BedrockEmbeddingProviderBuilder {
            client: aws_sdk_bedrockruntime::Client::new(config),
            model: model.into(),
            dimensions,
            batch_size: DEFAULT_EMBEDDING_BATCH_SIZE,
            region: config.region().map(|r| r.as_ref().to_owned()),
        }
    }

    /// Builds a provider from the default AWS credential chain (env vars, shared
    /// config files, IAM roles, SSO). The chain also supplies the region label
    /// rendered on the embed span. Async because the chain load is async.
    pub async fn from_default_chain(model: impl Into<String>, dimensions: usize) -> Result<BedrockEmbeddingProvider> {
        let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        Self::new(&config, model, dimensions)
    }

    /// Creates a provider from a preconfigured Bedrock Runtime client and an
    /// optional region label. `region` rides the embed span so dashboards can
    /// apply the right per-region Bedrock rate; `None` resolves to `"unknown"`.
    pub fn from_client(
        client: aws_sdk_bedrockruntime::Client,
        model: impl Into<String>,
        dimensions: usize,
        region: Option<String>,
    ) -> Result<BedrockEmbeddingProvider> {
        BedrockEmbeddingProviderBuilder {
            client,
            model: model.into(),
            dimensions,
            batch_size: DEFAULT_EMBEDDING_BATCH_SIZE,
            region,
        }
        .build()
    }

    #[cfg(test)]
    fn from_invoker(
        model: impl Into<String>,
        dimensions: usize,
        batch_size: usize,
        invoker: impl BedrockInvoker + Send + Sync + 'static,
    ) -> Result<Self> {
        build_provider(model.into(), dimensions, batch_size, Arc::new(invoker), None)
    }

    #[cfg(test)]
    fn from_invoker_with_region(
        model: impl Into<String>,
        dimensions: usize,
        batch_size: usize,
        invoker: impl BedrockInvoker + Send + Sync + 'static,
        region: Option<String>,
    ) -> Result<Self> {
        build_provider(model.into(), dimensions, batch_size, Arc::new(invoker), region)
    }

    async fn embed_chunk(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts.len() > self.batch_size {
            return Err(Error::EmbeddingResponse {
                provider: PROVIDER,
                reason: format!(
                    "embed_batch received {} inputs but Bedrock batch size is {}",
                    texts.len(),
                    self.batch_size
                ),
            });
        }

        let mut embeddings = Vec::with_capacity(texts.len());
        for text in texts {
            let body = serde_json::to_vec(&TitanEmbeddingRequest { input_text: text }).map_err(|err| {
                Error::EmbeddingResponse {
                    provider: PROVIDER,
                    reason: format!("failed to encode request JSON: {err}"),
                }
            })?;
            let response = self.invoker.invoke(&self.model, body).await?;
            let payload: TitanEmbeddingResponse =
                serde_json::from_slice(&response).map_err(|err| Error::EmbeddingResponse {
                    provider: PROVIDER,
                    reason: format!("response body was not valid embedding JSON: {err}"),
                })?;
            let usage = Usage::from(&payload);
            crate::usage::emit_usage(crate::usage::PROVIDER_BEDROCK, &self.model, "embed", usage);

            if payload.embedding.len() != self.dimensions {
                return Err(Error::EmbeddingResponse {
                    provider: PROVIDER,
                    reason: format!(
                        "response dimensions {} did not match configured dimensions {}",
                        payload.embedding.len(),
                        self.dimensions
                    ),
                });
            }
            embeddings.push(payload.embedding);
        }

        Ok(embeddings)
    }
}

#[async_trait]
impl EmbeddingProvider for BedrockEmbeddingProvider {
    #[tracing::instrument(level = "info", skip_all, name = "embed", fields(provider = "bedrock", model = %self.model, count = texts.len(), region = self.region.as_deref().unwrap_or("unknown")))]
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
impl BatchedEmbeddingProvider for BedrockEmbeddingProvider {
    async fn embed_batch(&self, texts: &[&str], _kind: EmbedKind) -> Result<Vec<Vec<f32>>> {
        self.embed_chunk(texts).await
    }

    fn max_batch_size(&self) -> usize {
        self.batch_size
    }
}

/// Builder for [`BedrockEmbeddingProvider`].
#[derive(Clone)]
pub struct BedrockEmbeddingProviderBuilder {
    client: aws_sdk_bedrockruntime::Client,
    model: String,
    dimensions: usize,
    batch_size: usize,
    region: Option<String>,
}

impl BedrockEmbeddingProviderBuilder {
    /// Overrides the internal request chunk size.
    ///
    /// Titan-compatible Bedrock embedding calls are single-input requests, so
    /// callers should normally leave this as `1`.
    pub fn with_batch_size(mut self, batch_size: usize) -> Self {
        self.batch_size = batch_size;
        self
    }

    /// Overrides the region label rendered on the embed span.
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Builds the provider.
    pub fn build(self) -> Result<BedrockEmbeddingProvider> {
        build_provider(
            self.model,
            self.dimensions,
            self.batch_size,
            Arc::new(self.client),
            self.region,
        )
    }
}

fn build_provider(
    model: String,
    dimensions: usize,
    batch_size: usize,
    invoker: Arc<DynBedrockInvoker>,
    region: Option<String>,
) -> Result<BedrockEmbeddingProvider> {
    if model.trim().is_empty() {
        return invalid_config("model must not be empty");
    }
    if dimensions == 0 {
        return invalid_config("dimensions must be greater than zero");
    }
    if batch_size == 0 {
        return invalid_config("batch size must be greater than zero");
    }

    Ok(BedrockEmbeddingProvider {
        invoker,
        model,
        dimensions,
        batch_size,
        region,
    })
}

fn invalid_config<T>(reason: impl Into<String>) -> Result<T> {
    Err(Error::InvalidEmbeddingConfig {
        provider: PROVIDER,
        reason: reason.into(),
    })
}

#[derive(Debug, Serialize)]
struct TitanEmbeddingRequest<'a> {
    #[serde(rename = "inputText")]
    input_text: &'a str,
}

#[derive(Debug, Deserialize)]
struct TitanEmbeddingResponse {
    embedding: Vec<f32>,
    #[serde(default, rename = "inputTextTokenCount")]
    input_text_token_count: Option<u32>,
}

impl From<&TitanEmbeddingResponse> for Usage {
    fn from(payload: &TitanEmbeddingResponse) -> Self {
        Self {
            prompt_tokens: payload.input_text_token_count,
            completion_tokens: None,
            total_tokens: None,
            cached_prompt_tokens: None,
            reasoning_tokens: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;

    use super::{BedrockEmbeddingProvider, BedrockInvoker, TitanEmbeddingResponse};
    use crate::embedding::{EmbedKind, EmbedProgress, EmbeddingProvider};
    use crate::usage::Usage;
    use crate::{Error, Result};

    #[derive(Default)]
    struct StubInvoker {
        calls: Mutex<Vec<(String, String)>>,
        responses: Mutex<Vec<Result<Vec<u8>>>>,
    }

    impl StubInvoker {
        fn with_responses(responses: Vec<Result<serde_json::Value>>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(
                    responses
                        .into_iter()
                        .map(|response| response.map(|value| serde_json::to_vec(&value).unwrap()))
                        .collect(),
                ),
            }
        }
    }

    #[async_trait]
    impl BedrockInvoker for StubInvoker {
        async fn invoke(&self, model_id: &str, body: Vec<u8>) -> Result<Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push((model_id.to_owned(), String::from_utf8(body).unwrap()));
            self.responses.lock().unwrap().remove(0)
        }
    }

    #[tokio::test]
    async fn embeds_titan_response() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1, 0.2, 0.3]
        }))]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 3, 1, invoker).expect("provider");

        let embeddings = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();

        assert_eq!(embeddings, vec![vec![0.1, 0.2, 0.3]]);
        assert_eq!(provider.model_id(), "amazon.titan-embed-text-v2:0");
        assert_eq!(provider.dimensions(), 3);
    }

    #[tokio::test]
    async fn auto_chunks_and_preserves_order() {
        let invoker = Arc::new(StubInvoker::with_responses(vec![
            Ok(serde_json::json!({ "embedding": [1.0, 1.5] })),
            Ok(serde_json::json!({ "embedding": [2.0, 2.5] })),
            Ok(serde_json::json!({ "embedding": [3.0, 3.5] })),
        ]));
        let provider =
            BedrockEmbeddingProvider::from_invoker_arc(invoker.clone(), "amazon.titan-embed-text-v2:0", 2, 1)
                .expect("provider");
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
                EmbedProgress { completed: 1, total: 3 },
                EmbedProgress { completed: 2, total: 3 },
                EmbedProgress { completed: 3, total: 3 }
            ]
        );
        assert_eq!(invoker.calls.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn cancellation_stops_after_completed_chunk() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1, 0.2]
        }))]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 2, 1, invoker).expect("provider");

        let callback = |_update: EmbedProgress| ControlFlow::Break(());
        let error = provider
            .embed(&["text-1", "text-2"], EmbedKind::Document, Some(&callback))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::Cancelled));
    }

    #[tokio::test]
    async fn reports_service_errors() {
        let invoker = StubInvoker::with_responses(vec![Err(Error::EmbeddingApi {
            provider: "Bedrock",
            status: 500,
            message: "service unavailable".to_owned(),
        })]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 2, 1, invoker).expect("provider");

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "Bedrock",
                status: 500,
                message
            } if message == "service unavailable"
        ));
    }

    #[tokio::test]
    async fn rejects_malformed_payloads() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1]
        }))]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 2, 1, invoker).expect("provider");

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingResponse {
                provider: "Bedrock",
                ..
            }
        ));
    }

    #[test]
    fn builder_rejects_invalid_configuration() {
        let invoker = StubInvoker::default();
        let error = BedrockEmbeddingProvider::from_invoker("", 2, 1, invoker).err().unwrap();

        assert!(matches!(
            error,
            Error::InvalidEmbeddingConfig {
                provider: "Bedrock",
                ..
            }
        ));
    }

    impl BedrockEmbeddingProvider {
        fn from_invoker_arc(
            invoker: Arc<StubInvoker>,
            model: impl Into<String>,
            dimensions: usize,
            batch_size: usize,
        ) -> Result<Self> {
            super::build_provider(model.into(), dimensions, batch_size, invoker, None)
        }
    }

    #[test]
    fn input_text_token_count_maps_to_prompt_tokens() {
        let payload = TitanEmbeddingResponse {
            embedding: vec![0.1, 0.2],
            input_text_token_count: Some(13),
        };
        let usage = Usage::from(&payload);
        assert_eq!(
            usage,
            Usage {
                prompt_tokens: Some(13),
                completion_tokens: None,
                total_tokens: None,
                cached_prompt_tokens: None,
                reasoning_tokens: None,
            }
        );
    }

    #[test]
    fn missing_input_text_token_count_yields_none() {
        let payload = TitanEmbeddingResponse {
            embedding: vec![0.1, 0.2],
            input_text_token_count: None,
        };
        assert_eq!(Usage::from(&payload), Usage::EMPTY);
    }

    #[test]
    fn titan_response_deserializes_input_text_token_count() {
        let body = serde_json::json!({
            "embedding": [0.1, 0.2, 0.3],
            "inputTextTokenCount": 17
        });
        let payload: TitanEmbeddingResponse = serde_json::from_value(body).unwrap();
        assert_eq!(payload.input_text_token_count, Some(17));
    }

    #[tokio::test]
    async fn embed_succeeds_with_input_text_token_count_present() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1, 0.2, 0.3],
            "inputTextTokenCount": 9
        }))]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 3, 1, invoker).expect("provider");

        let embeddings = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        assert_eq!(embeddings, vec![vec![0.1, 0.2, 0.3]]);
    }

    #[tokio::test]
    async fn embed_emits_usage_event_with_only_prompt_tokens() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1, 0.2, 0.3],
            "inputTextTokenCount": 9
        }))]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 3, 1, invoker).expect("provider");

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("bedrock"));
        assert_eq!(event.str("model"), Some("amazon.titan-embed-text-v2:0"));
        assert_eq!(event.str("operation"), Some("embed"));
        assert_eq!(event.u64("prompt_tokens"), Some(9));
        assert!(!event.has("completion_tokens"));
        assert!(!event.has("total_tokens"));
        assert!(!event.has("cached_prompt_tokens"));
        assert!(!event.has("reasoning_tokens"));
    }

    #[tokio::test]
    async fn embed_span_records_region_when_provider_carries_one() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1, 0.2, 0.3],
            "inputTextTokenCount": 9
        }))]);
        let provider = BedrockEmbeddingProvider::from_invoker_with_region(
            "amazon.titan-embed-text-v2:0",
            3,
            1,
            invoker,
            Some("us-west-2".to_owned()),
        )
        .expect("provider");

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].span_str("region"), Some("us-west-2"));
    }

    #[tokio::test]
    async fn embed_span_records_unknown_region_when_provider_has_none() {
        let invoker = StubInvoker::with_responses(vec![Ok(serde_json::json!({
            "embedding": [0.1, 0.2, 0.3],
            "inputTextTokenCount": 9
        }))]);
        let provider =
            BedrockEmbeddingProvider::from_invoker("amazon.titan-embed-text-v2:0", 3, 1, invoker).expect("provider");

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].span_str("region"), Some("unknown"));
    }
}
