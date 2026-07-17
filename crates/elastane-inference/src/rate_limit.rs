use std::cmp;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::extraction::{ExtractionContext, ExtractionProvider, ExtractionResult};
use crate::{Error, Result};

const DEFAULT_WINDOW: Duration = Duration::from_secs(60);
const RETRYABLE_STATUS_CODES: [u16; 5] = [429, 500, 502, 503, 504];

/// Prometheus counter name for retries. Pinned here next to the emit site
/// (every label is local at the retry decision, so the metric is recorded
/// inline rather than via the `tracing`→`metrics` Layer).
const RETRIES_METRIC: &str = "elastane_llm_retries_total";

/// Bounded `reason` label values for [`RETRIES_METRIC`].
const RETRY_REASON_RATE_LIMITED: &str = "rate_limited";
const RETRY_REASON_SERVER_ERROR: &str = "server_error";
const RETRY_REASON_TRANSPORT: &str = "transport";

fn retry_reason_label(error: &Error) -> &'static str {
    match error {
        Error::Transport(_) => RETRY_REASON_TRANSPORT,
        Error::EmbeddingApi { status, .. } | Error::ExtractionApi { status, .. } => match *status {
            429 => RETRY_REASON_RATE_LIMITED,
            _ => RETRY_REASON_SERVER_ERROR,
        },
        _ => RETRY_REASON_SERVER_ERROR,
    }
}

type TokenEstimator = dyn Fn(&[&str]) -> usize + Send + Sync;

/// Configuration for embedding request pacing and retry behavior.
#[derive(Clone, Debug)]
pub struct RateLimitConfig {
    /// Maximum embedding requests allowed per minute.
    pub requests_per_minute: Option<usize>,
    /// Optional token budget allowed per minute.
    pub tokens_per_minute: Option<usize>,
    /// Number of retries after the initial failed attempt.
    pub max_retries: usize,
    /// Initial backoff delay applied before the first retry.
    pub initial_backoff: Duration,
    /// Maximum backoff delay between retries.
    pub max_backoff: Duration,
    /// Multiplier applied after each retry.
    pub backoff_multiplier: f64,
}

impl RateLimitConfig {
    /// Validate the configuration before constructing a wrapper.
    pub fn validate(&self) -> Result<()> {
        if self.requests_per_minute.is_none() && self.tokens_per_minute.is_none() {
            return Err(Error::InvalidRateLimitConfig {
                reason: "at least one rate limit must be configured".to_owned(),
            });
        }
        if self.requests_per_minute == Some(0) {
            return Err(Error::InvalidRateLimitConfig {
                reason: "requests per minute must be greater than zero".to_owned(),
            });
        }
        if self.tokens_per_minute == Some(0) {
            return Err(Error::InvalidRateLimitConfig {
                reason: "tokens per minute must be greater than zero".to_owned(),
            });
        }
        if self.initial_backoff.is_zero() {
            return Err(Error::InvalidRateLimitConfig {
                reason: "initial backoff must be greater than zero".to_owned(),
            });
        }
        if self.max_backoff.is_zero() {
            return Err(Error::InvalidRateLimitConfig {
                reason: "max backoff must be greater than zero".to_owned(),
            });
        }
        if self.initial_backoff > self.max_backoff {
            return Err(Error::InvalidRateLimitConfig {
                reason: "initial backoff must not exceed max backoff".to_owned(),
            });
        }
        if self.backoff_multiplier < 1.0 {
            return Err(Error::InvalidRateLimitConfig {
                reason: "backoff multiplier must be at least 1.0".to_owned(),
            });
        }

        Ok(())
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_minute: Some(3_000),
            tokens_per_minute: None,
            max_retries: 3,
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(5),
            backoff_multiplier: 2.0,
        }
    }
}

/// Generic rate-limited embedding wrapper with retry support.
#[derive(Clone)]
pub struct RateLimited<P> {
    inner: P,
    /// Bounded provider label minted onto the retry counter. Must match the
    /// `PROVIDER_*` constants in [`crate::usage`] so retry rates and token
    /// counts share the same `provider` axis in the metrics backend.
    provider: &'static str,
    config: RateLimitConfig,
    token_estimator: Option<Arc<TokenEstimator>>,
    state: Arc<Mutex<RateLimitState>>,
    window: Duration,
}

impl<P> RateLimited<P> {
    /// Construct a wrapper that enforces request-based limits.
    pub fn new(provider: &'static str, inner: P, config: RateLimitConfig) -> Result<Self> {
        Self::build(provider, inner, config, None, DEFAULT_WINDOW)
    }

    /// Construct a wrapper that also enforces token-based limits.
    pub fn with_token_estimator(
        provider: &'static str,
        inner: P,
        config: RateLimitConfig,
        estimator: impl Fn(&[&str]) -> usize + Send + Sync + 'static,
    ) -> Result<Self> {
        Self::build(provider, inner, config, Some(Arc::new(estimator)), DEFAULT_WINDOW)
    }

    #[cfg(test)]
    pub(crate) fn with_test_window(
        provider: &'static str,
        inner: P,
        config: RateLimitConfig,
        window: Duration,
    ) -> Result<Self> {
        Self::build(provider, inner, config, None, window)
    }

    #[cfg(test)]
    pub(crate) fn with_token_estimator_and_window(
        provider: &'static str,
        inner: P,
        config: RateLimitConfig,
        estimator: impl Fn(&[&str]) -> usize + Send + Sync + 'static,
        window: Duration,
    ) -> Result<Self> {
        Self::build(provider, inner, config, Some(Arc::new(estimator)), window)
    }

    fn build(
        provider: &'static str,
        inner: P,
        config: RateLimitConfig,
        token_estimator: Option<Arc<TokenEstimator>>,
        window: Duration,
    ) -> Result<Self> {
        config.validate()?;

        if config.tokens_per_minute.is_some() && token_estimator.is_none() {
            return Err(Error::InvalidRateLimitConfig {
                reason: "token rate limits require a token estimator".to_owned(),
            });
        }

        Ok(Self {
            inner,
            provider,
            config,
            token_estimator,
            state: Arc::new(Mutex::new(RateLimitState::default())),
            window,
        })
    }

    /// Access the wrapped provider.
    pub fn inner(&self) -> &P {
        &self.inner
    }

    async fn acquire_budget(&self, texts: &[&str]) {
        let token_cost = self
            .token_estimator
            .as_ref()
            .map(|estimator| estimator(texts))
            .unwrap_or(0);

        let sleep_for = {
            let mut state = self.state.lock().await;
            state.reserve(&self.config, token_cost, self.window)
        };

        if !sleep_for.is_zero() {
            tokio::time::sleep(sleep_for).await;
        }
    }

    async fn embed_batch_with_retries(&self, texts: &[&str], kind: EmbedKind) -> Result<Vec<Vec<f32>>>
    where
        P: BatchedEmbeddingProvider,
    {
        let mut retries = 0usize;
        let mut next_backoff = self.config.initial_backoff;

        loop {
            self.acquire_budget(texts).await;

            match self.inner.embed_batch(texts, kind).await {
                Ok(embeddings) => return Ok(embeddings),
                Err(error) if retries < self.config.max_retries && is_retryable(&error) => {
                    metrics::counter!(
                        RETRIES_METRIC,
                        "provider" => self.provider,
                        "reason" => retry_reason_label(&error),
                    )
                    .increment(1);
                    tokio::time::sleep(next_backoff).await;
                    retries += 1;
                    next_backoff = scale_backoff(next_backoff, self.config.max_backoff, self.config.backoff_multiplier);
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn extract_with_retries(&self, text: &str, context: &ExtractionContext) -> Result<ExtractionResult>
    where
        P: ExtractionProvider,
    {
        let mut retries = 0usize;
        let mut next_backoff = self.config.initial_backoff;

        loop {
            self.acquire_budget(&[text]).await;

            match self.inner.extract(text, context).await {
                Ok(result) => return Ok(result),
                Err(error) if retries < self.config.max_retries && is_retryable(&error) => {
                    metrics::counter!(
                        RETRIES_METRIC,
                        "provider" => self.provider,
                        "reason" => retry_reason_label(&error),
                    )
                    .increment(1);
                    tokio::time::sleep(next_backoff).await;
                    retries += 1;
                    next_backoff = scale_backoff(next_backoff, self.config.max_backoff, self.config.backoff_multiplier);
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[async_trait]
impl<P> EmbeddingProvider for RateLimited<P>
where
    P: BatchedEmbeddingProvider + Send + Sync,
{
    #[tracing::instrument(level = "info", skip_all, name = "embed", fields(model = %self.inner.model_id(), count = texts.len(), rate_limited = true))]
    async fn embed(
        &self,
        texts: &[&str],
        kind: EmbedKind,
        progress: Option<&ProgressCallback>,
    ) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Err(Error::EmptyInput);
        }

        let total = texts.len();
        let mut completed = 0usize;
        let mut all_embeddings = Vec::with_capacity(total);

        for (chunk_index, chunk) in texts.chunks(self.inner.max_batch_size()).enumerate() {
            tracing::debug!(chunk_index, chunk_size = chunk.len(), "embed chunk");
            let embeddings = self.embed_batch_with_retries(chunk, kind).await?;
            completed += chunk.len();
            all_embeddings.extend(embeddings);

            if let Some(callback) = progress
                && let std::ops::ControlFlow::Break(()) = callback(EmbedProgress { completed, total })
            {
                return Err(Error::Cancelled);
            }
        }

        Ok(all_embeddings)
    }

    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn dimensions(&self) -> usize {
        self.inner.dimensions()
    }
}

#[async_trait]
impl<P> ExtractionProvider for RateLimited<P>
where
    P: ExtractionProvider + Send + Sync,
{
    // Unlike the embedding impl, no `extract` span is opened here: the inner
    // provider's `extract` already carries the instrumented span that
    // `LlmMetricsLayer` counts and that emits the usage event, so a second span
    // would double-count `elastane_llm_calls_total`. This wrapper only adds
    // request/token pacing and retries.
    async fn extract(&self, text: &str, context: &ExtractionContext) -> Result<ExtractionResult> {
        if text.is_empty() {
            return Err(Error::EmptyInput);
        }
        self.extract_with_retries(text, context).await
    }
}

#[derive(Debug)]
struct RateLimitState {
    next_request_at: Instant,
    next_token_at: Instant,
}

impl Default for RateLimitState {
    fn default() -> Self {
        let now = Instant::now();
        Self {
            next_request_at: now,
            next_token_at: now,
        }
    }
}

impl RateLimitState {
    fn reserve(&mut self, config: &RateLimitConfig, token_cost: usize, window: Duration) -> Duration {
        let now = Instant::now();
        let permit_at = cmp::max(now, cmp::max(self.next_request_at, self.next_token_at));

        if let Some(requests_per_minute) = config.requests_per_minute {
            self.next_request_at = permit_at + divide_duration(window, requests_per_minute);
        } else {
            self.next_request_at = permit_at;
        }

        if let Some(tokens_per_minute) = config.tokens_per_minute {
            self.next_token_at = permit_at + multiply_duration(divide_duration(window, tokens_per_minute), token_cost);
        } else {
            self.next_token_at = permit_at;
        }

        permit_at.saturating_duration_since(now)
    }
}

fn is_retryable(error: &Error) -> bool {
    match error {
        Error::Transport(_) => true,
        Error::EmbeddingApi { status, .. } | Error::ExtractionApi { status, .. } => {
            RETRYABLE_STATUS_CODES.contains(status)
        }
        _ => false,
    }
}

fn divide_duration(duration: Duration, divisor: usize) -> Duration {
    Duration::from_secs_f64(duration.as_secs_f64() / divisor as f64)
}

fn multiply_duration(duration: Duration, factor: usize) -> Duration {
    Duration::from_secs_f64(duration.as_secs_f64() * factor as f64)
}

fn scale_backoff(backoff: Duration, max_backoff: Duration, multiplier: f64) -> Duration {
    Duration::from_secs_f64((backoff.as_secs_f64() * multiplier).min(max_backoff.as_secs_f64()))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::{RateLimitConfig, RateLimited};
    use crate::Error;
    use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider};
    use crate::openai::OpenAiEmbeddingProvider;
    use crate::usage::PROVIDER_OPENAI;

    #[tokio::test]
    async fn rejects_missing_limits() {
        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .build()
            .unwrap();

        let error = RateLimited::new(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: None,
                tokens_per_minute: None,
                ..RateLimitConfig::default()
            },
        )
        .err()
        .unwrap();

        assert!(matches!(error, Error::InvalidRateLimitConfig { .. }));
    }

    #[tokio::test]
    async fn rejects_token_limit_without_estimator() {
        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .build()
            .unwrap();

        let error = RateLimited::new(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: None,
                tokens_per_minute: Some(100),
                ..RateLimitConfig::default()
            },
        )
        .err()
        .unwrap();

        assert!(matches!(error, Error::InvalidRateLimitConfig { .. }));
    }

    #[tokio::test]
    async fn rate_limits_requests_per_chunk() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }]
            })))
            .expect(3)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .with_batch_size(1)
            .build()
            .unwrap();
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: Some(3),
                tokens_per_minute: None,
                max_retries: 0,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(90),
        )
        .unwrap();

        let started = Instant::now();
        let embeddings = wrapper
            .embed(&["a", "b", "c"], EmbedKind::Document, None)
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(embeddings.len(), 3);
        assert!(elapsed >= Duration::from_millis(55));
    }

    #[tokio::test]
    async fn rate_limits_tokens_per_chunk() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }]
            })))
            .expect(2)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .with_batch_size(1)
            .build()
            .unwrap();
        let wrapper = RateLimited::with_token_estimator_and_window(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: None,
                tokens_per_minute: Some(4),
                max_retries: 0,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            |texts| texts.iter().map(|text| text.len()).sum(),
            Duration::from_millis(80),
        )
        .unwrap();

        let started = Instant::now();
        wrapper.embed(&["ab", "cd"], EmbedKind::Document, None).await.unwrap();

        assert!(started.elapsed() >= Duration::from_millis(35));
    }

    #[tokio::test]
    async fn retries_retryable_failures_and_returns_embeddings() {
        let server = MockServer::start().await;
        let attempts = Arc::new(Mutex::new(0usize));
        let seen_attempts = attempts.clone();

        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(move |_request: &Request| {
                let mut attempt = seen_attempts.lock().unwrap();
                *attempt += 1;
                if *attempt == 1 {
                    ResponseTemplate::new(429).set_body_json(serde_json::json!({
                        "error": { "message": "slow down" }
                    }))
                } else {
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "data": [{ "index": 0, "embedding": [0.1, 0.2] }]
                    }))
                }
            })
            .expect(2)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .with_batch_size(1)
            .build()
            .unwrap();
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 1,
                initial_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(10),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(10),
        )
        .unwrap();

        let embeddings = wrapper.embed(&["a"], EmbedKind::Document, None).await.unwrap();
        assert_eq!(embeddings, vec![vec![0.1, 0.2]]);
    }

    #[tokio::test]
    async fn non_retryable_failures_return_immediately() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": { "message": "invalid API key" }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("bad-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 3,
                initial_backoff: Duration::from_millis(10),
                max_backoff: Duration::from_millis(10),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(10),
        )
        .unwrap();

        let error = wrapper.embed(&["a"], EmbedKind::Document, None).await.unwrap_err();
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
    async fn progress_and_cancellation_still_work_when_wrapped() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/embeddings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "index": 0, "embedding": [0.1, 0.2] }]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = OpenAiEmbeddingProvider::builder("test-key", "text-embedding-3-small", 2)
            .with_base_url(server.uri())
            .with_batch_size(1)
            .build()
            .unwrap();
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            provider,
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 0,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(10),
        )
        .unwrap();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let progress_seen = seen.clone();
        let callback = move |update: EmbedProgress| {
            progress_seen.lock().unwrap().push(update);
            std::ops::ControlFlow::Break(())
        };

        let error = wrapper
            .embed(&["a", "b"], EmbedKind::Document, Some(&callback))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Cancelled));
        assert_eq!(*seen.lock().unwrap(), vec![EmbedProgress { completed: 1, total: 2 }]);
    }

    /// Batched provider that records the kind each `embed_batch` call carried,
    /// so a test can assert the wrapper threads it through unchanged.
    struct KindRecordingProvider {
        kinds: Arc<Mutex<Vec<EmbedKind>>>,
    }

    #[async_trait::async_trait]
    impl EmbeddingProvider for KindRecordingProvider {
        async fn embed(
            &self,
            texts: &[&str],
            kind: EmbedKind,
            _progress: Option<&crate::embedding::ProgressCallback>,
        ) -> crate::Result<Vec<Vec<f32>>> {
            self.embed_batch(texts, kind).await
        }

        fn model_id(&self) -> &str {
            "kind-recorder"
        }

        fn dimensions(&self) -> usize {
            1
        }
    }

    #[async_trait::async_trait]
    impl BatchedEmbeddingProvider for KindRecordingProvider {
        async fn embed_batch(&self, texts: &[&str], kind: EmbedKind) -> crate::Result<Vec<Vec<f32>>> {
            self.kinds.lock().unwrap().push(kind);
            Ok(texts.iter().map(|_| vec![0.0]).collect())
        }

        fn max_batch_size(&self) -> usize {
            1
        }
    }

    #[tokio::test]
    async fn wrapper_threads_kind_to_inner_batches() {
        let kinds = Arc::new(Mutex::new(Vec::new()));
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            KindRecordingProvider { kinds: kinds.clone() },
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 0,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(10),
        )
        .unwrap();

        wrapper.embed(&["a", "b"], EmbedKind::Query, None).await.unwrap();

        assert_eq!(*kinds.lock().unwrap(), vec![EmbedKind::Query, EmbedKind::Query]);
    }

    // ── extraction wrapper ──────────────────────────────────────────

    use crate::extraction::{ExtractionContext, ExtractionProvider, ExtractionResult, Fact, MemoryType};

    /// Extraction provider scripted with a per-call sequence of outcomes and a
    /// call counter, so a test can assert pacing and retry behavior without HTTP.
    struct ScriptedExtraction {
        /// One entry consumed per call; `None` means succeed, `Some(status)` means
        /// fail with that `ExtractionApi` status.
        outcomes: Mutex<std::collections::VecDeque<Option<u16>>>,
        calls: Arc<Mutex<usize>>,
    }

    impl ScriptedExtraction {
        fn new(outcomes: impl IntoIterator<Item = Option<u16>>, calls: Arc<Mutex<usize>>) -> Self {
            Self {
                outcomes: Mutex::new(outcomes.into_iter().collect()),
                calls,
            }
        }
    }

    #[async_trait::async_trait]
    impl ExtractionProvider for ScriptedExtraction {
        async fn extract(&self, _text: &str, _context: &ExtractionContext) -> crate::Result<ExtractionResult> {
            *self.calls.lock().unwrap() += 1;
            let outcome = self.outcomes.lock().unwrap().pop_front().flatten();
            match outcome {
                None => Ok(ExtractionResult {
                    facts: vec![Fact {
                        text: "a claim".to_owned(),
                    }],
                    ..ExtractionResult::default()
                }),
                Some(status) => Err(Error::ExtractionApi {
                    status,
                    message: "scripted failure".to_owned(),
                }),
            }
        }
    }

    #[tokio::test]
    async fn rate_limits_extraction_requests() {
        let calls = Arc::new(Mutex::new(0usize));
        let inner = ScriptedExtraction::new([None, None, None], calls.clone());
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            inner,
            RateLimitConfig {
                requests_per_minute: Some(3),
                tokens_per_minute: None,
                max_retries: 0,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(90),
        )
        .unwrap();

        let context = ExtractionContext::new(MemoryType::Semantic);
        let started = Instant::now();
        for _ in 0..3 {
            wrapper.extract("some text", &context).await.unwrap();
        }
        let elapsed = started.elapsed();

        assert_eq!(*calls.lock().unwrap(), 3);
        // Three requests in a 90ms / 3-per-window budget pace to ~two 30ms gaps.
        assert!(
            elapsed >= Duration::from_millis(55),
            "expected pacing, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn retries_retryable_extraction_failures() {
        let calls = Arc::new(Mutex::new(0usize));
        // First call rate-limited (429), then success.
        let inner = ScriptedExtraction::new([Some(429), None], calls.clone());
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            inner,
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 1,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(10),
        )
        .unwrap();

        let context = ExtractionContext::new(MemoryType::Semantic);
        let result = wrapper.extract("some text", &context).await.unwrap();
        assert_eq!(result.facts.len(), 1);
        assert_eq!(*calls.lock().unwrap(), 2, "one retry after the 429");
    }

    #[tokio::test]
    async fn non_retryable_extraction_failure_returns_immediately() {
        let calls = Arc::new(Mutex::new(0usize));
        let inner = ScriptedExtraction::new([Some(401)], calls.clone());
        let wrapper = RateLimited::with_test_window(
            PROVIDER_OPENAI,
            inner,
            RateLimitConfig {
                requests_per_minute: Some(100),
                tokens_per_minute: None,
                max_retries: 3,
                initial_backoff: Duration::from_millis(1),
                max_backoff: Duration::from_millis(1),
                backoff_multiplier: 1.0,
            },
            Duration::from_millis(10),
        )
        .unwrap();

        let context = ExtractionContext::new(MemoryType::Semantic);
        let error = wrapper.extract("some text", &context).await.unwrap_err();
        assert!(matches!(error, Error::ExtractionApi { status: 401, .. }));
        assert_eq!(*calls.lock().unwrap(), 1, "a 401 is not retried");
    }
}
