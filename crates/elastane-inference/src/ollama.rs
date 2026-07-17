use std::ops::ControlFlow;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};

use crate::embedding::{BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::usage::Usage;
use crate::{Error, Result};

const PROVIDER: &str = "Ollama";
const DEFAULT_EMBEDDING_BATCH_SIZE: usize = 128;
// Higher than the remote providers' timeout: a local server cold-loads model
// weights on the first request, and CPU inference of a full batch is slow.
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const DEFAULT_PORT: u16 = 11434;

/// Ollama embedding provider, backed by a local Ollama server's native
/// `/api/embed` endpoint. The server is keyless; no credential is sent.
///
/// Requests always carry `truncate: false`: input that exceeds the model's
/// context window fails loudly instead of embedding a silently truncated
/// prefix.
#[derive(Clone, Debug)]
pub struct OllamaEmbeddingProvider {
    client: Client,
    endpoint: Url,
    model: String,
    dimensions: usize,
    batch_size: usize,
}

impl OllamaEmbeddingProvider {
    /// Creates a provider using the host resolved from `OLLAMA_HOST`.
    pub fn new(model: impl Into<String>, dimensions: usize) -> Result<Self> {
        Self::builder(model, dimensions).build()
    }

    /// Creates a configurable builder for the provider. The default base URL
    /// is resolved from the `OLLAMA_HOST` environment variable.
    pub fn builder(model: impl Into<String>, dimensions: usize) -> OllamaEmbeddingProviderBuilder {
        OllamaEmbeddingProviderBuilder {
            model: model.into(),
            dimensions,
            base_url: resolve_host(std::env::var("OLLAMA_HOST").ok().as_deref()),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            batch_size: DEFAULT_EMBEDDING_BATCH_SIZE,
        }
    }

    async fn embed_chunk(&self, texts: &[&str], kind: EmbedKind) -> Result<Vec<Vec<f32>>> {
        let prefixed: Option<Vec<String>> = prefix_for(base_model(&self.model), kind)
            .map(|prefix| texts.iter().map(|text| format!("{prefix}{text}")).collect());
        let input: Vec<&str> = match &prefixed {
            Some(prefixed) => prefixed.iter().map(String::as_str).collect(),
            None => texts.to_vec(),
        };

        let response = self
            .client
            .post(self.endpoint.clone())
            .json(&EmbedRequest {
                model: &self.model,
                input: &input,
                truncate: false,
            })
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            return Err(api_error(response).await);
        }

        let payload: EmbedResponse = response.json().await?;
        let usage = usage_from_prompt_eval_count(payload.prompt_eval_count);
        crate::usage::emit_usage(crate::usage::PROVIDER_OLLAMA, &self.model, "embed", usage);
        normalize_embeddings(texts.len(), self.dimensions, payload.embeddings)
    }
}

#[async_trait]
impl EmbeddingProvider for OllamaEmbeddingProvider {
    #[tracing::instrument(level = "info", skip_all, name = "embed", fields(provider = "ollama", model = %self.model, count = texts.len()))]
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

        for (chunk_index, chunk) in texts.chunks(self.batch_size).enumerate() {
            tracing::debug!(chunk_index, chunk_size = chunk.len(), "embed chunk");
            let embeddings = self.embed_chunk(chunk, kind).await?;
            completed += chunk.len();
            all_embeddings.extend(embeddings);

            if let Some(callback) = progress {
                if let ControlFlow::Break(()) = callback(EmbedProgress { completed, total }) {
                    return Err(Error::Cancelled);
                }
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
impl BatchedEmbeddingProvider for OllamaEmbeddingProvider {
    async fn embed_batch(&self, texts: &[&str], kind: EmbedKind) -> Result<Vec<Vec<f32>>> {
        self.embed_chunk(texts, kind).await
    }

    fn max_batch_size(&self) -> usize {
        self.batch_size
    }
}

/// Builder for [`OllamaEmbeddingProvider`].
#[derive(Clone, Debug)]
pub struct OllamaEmbeddingProviderBuilder {
    model: String,
    dimensions: usize,
    base_url: String,
    timeout: Duration,
    batch_size: usize,
}

impl OllamaEmbeddingProviderBuilder {
    /// Overrides the server base URL, bypassing `OLLAMA_HOST` resolution.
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
    pub fn build(self) -> Result<OllamaEmbeddingProvider> {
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
            .join("api/embed")
            .map_err(|err| Error::InvalidEmbeddingConfig {
                provider: PROVIDER,
                reason: format!("failed to derive embed endpoint: {err}"),
            })?;

        let client = Client::builder().timeout(self.timeout).build()?;

        Ok(OllamaEmbeddingProvider {
            client,
            endpoint,
            model: self.model,
            dimensions: self.dimensions,
            batch_size: self.batch_size,
        })
    }
}

// Metadata endpoints (`/api/tags`, `/api/show`) answer from the model
// registry without loading weights, so they get a short timeout.
const METADATA_TIMEOUT_SECS: u64 = 10;

/// Model metadata reported by the local server's `POST /api/show`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OllamaModelInfo {
    /// Declared capabilities (e.g. `"embedding"`, `"completion"`).
    pub capabilities: Vec<String>,
    /// The context window the server runs the model at, when reported.
    pub context_length: Option<u64>,
}

/// Fetches the served artifact digest for `model` from `GET /api/tags`.
///
/// The digest is the content identity of the weights blob behind the model
/// name — the value the embedding config records at config time and serve
/// start verifies. A model that is not pulled is a configuration error naming
/// the `ollama pull` remediation.
pub async fn fetch_model_digest(base_url: &str, model: &str) -> Result<String> {
    let response = metadata_client()?
        .get(metadata_endpoint(base_url, "api/tags")?)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(api_error(response).await);
    }

    let payload: TagsResponse = response.json().await?;
    payload
        .models
        .into_iter()
        .find(|entry| model_name_matches(&entry.name, model))
        .map(|entry| entry.digest)
        .ok_or_else(|| Error::InvalidEmbeddingConfig {
            provider: PROVIDER,
            reason: format!("model `{model}` is not pulled on the Ollama server; run `ollama pull {model}`"),
        })
}

/// Fetches capabilities and the served context length for `model` from
/// `POST /api/show`.
pub async fn show_model(base_url: &str, model: &str) -> Result<OllamaModelInfo> {
    let response = metadata_client()?
        .post(metadata_endpoint(base_url, "api/show")?)
        .json(&ShowRequest { model })
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(api_error(response).await);
    }

    let payload: ShowResponse = response.json().await?;
    // `model_info` keys the context length by architecture
    // (`<arch>.context_length`), so match on the suffix.
    let context_length = payload
        .model_info
        .iter()
        .find(|(key, _)| key.ends_with(".context_length"))
        .and_then(|(_, value)| value.as_u64());

    Ok(OllamaModelInfo {
        capabilities: payload.capabilities,
        context_length,
    })
}

fn metadata_client() -> Result<Client> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(METADATA_TIMEOUT_SECS))
        .build()?)
}

fn metadata_endpoint(base_url: &str, path: &str) -> Result<Url> {
    Url::parse(base_url)
        .and_then(|url| url.join(path))
        .map_err(|err| Error::InvalidEmbeddingConfig {
            provider: PROVIDER,
            reason: format!("invalid base URL: {err}"),
        })
}

/// `/api/tags` lists fully tagged names (`all-minilm:latest`); an untagged
/// configured name matches its `:latest` build, mirroring Ollama's own name
/// normalization.
fn model_name_matches(listed: &str, configured: &str) -> bool {
    listed == configured || (!configured.contains(':') && listed == format!("{configured}:latest"))
}

/// Resolves an `OLLAMA_HOST` value to a base URL, following the parsing rules
/// of Ollama's own client tooling so every Ollama client on the machine
/// agrees on the target server.
///
/// Unset or blank resolves to `http://localhost:11434`. A bare `host` or
/// `host:port` gets an `http://` scheme with the Ollama default port 11434.
/// An explicit `http://` or `https://` scheme switches the default port to
/// the scheme's own (80/443) — that asymmetry is Ollama's documented
/// behavior, not an accident. Any path suffix is dropped.
pub fn resolve_host(value: Option<&str>) -> String {
    let trimmed = value.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return format!("http://localhost:{DEFAULT_PORT}");
    }

    let (scheme, rest, default_port) = match trimmed.split_once("://") {
        None => ("http", trimmed, DEFAULT_PORT),
        Some(("http", rest)) => ("http", rest, 80),
        Some(("https", rest)) => ("https", rest, 443),
        Some((scheme, rest)) => (scheme, rest, DEFAULT_PORT),
    };

    let hostport = rest.split('/').next().unwrap_or("");
    let (host, port) = split_host_port(hostport, default_port);
    format!("{scheme}://{host}:{port}")
}

fn split_host_port(hostport: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|port| port.parse().ok())
                .unwrap_or(default_port);
            return (format!("[{host}]"), port);
        }
    }

    match hostport.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse() {
            Ok(port) => (nonempty_host(host), port),
            Err(_) => (nonempty_host(hostport), default_port),
        },
        // More than one colon without brackets: a bare IPv6 address.
        Some(_) => (format!("[{hostport}]"), default_port),
        None => (nonempty_host(hostport), default_port),
    }
}

fn nonempty_host(host: &str) -> String {
    if host.is_empty() {
        "localhost".to_owned()
    } else {
        host.to_owned()
    }
}

/// Strips the Ollama tag from a model name (`nomic-embed-text:v1.5` →
/// `nomic-embed-text`). The tag selects a build of the same model family;
/// the task-prefix contract is defined per family.
fn base_model(model: &str) -> &str {
    model.split_once(':').map_or(model, |(base, _tag)| base)
}

/// Task prefix expected by asymmetric models, keyed on the base model name.
/// The mapping is built in — a pure function of the locked (provider, model)
/// tuple — so the embedding model lock still identifies the vector space.
/// Unknown models get no prefix. Strings come from each model's card.
fn prefix_for(base: &str, kind: EmbedKind) -> Option<&'static str> {
    match (base, kind) {
        ("nomic-embed-text", EmbedKind::Document) => Some("search_document: "),
        ("nomic-embed-text", EmbedKind::Query) => Some("search_query: "),
        ("embeddinggemma", EmbedKind::Document) => Some("title: none | text: "),
        ("embeddinggemma", EmbedKind::Query) => Some("task: search result | query: "),
        _ => None,
    }
}

fn invalid_config<T>(reason: impl Into<String>) -> Result<T> {
    Err(Error::InvalidEmbeddingConfig {
        provider: PROVIDER,
        reason: reason.into(),
    })
}

/// Maps a non-success response to the API error variant, preferring the
/// server's error envelope message over the bare status reason.
async fn api_error(response: reqwest::Response) -> Error {
    let status = response.status();
    let message = response
        .json::<OllamaErrorEnvelope>()
        .await
        .ok()
        .and_then(|payload| payload.error)
        .unwrap_or_else(|| status.canonical_reason().unwrap_or("unknown API error").to_owned());
    Error::EmbeddingApi {
        provider: PROVIDER,
        status: status.as_u16(),
        message,
    }
}

/// Maps the response's `prompt_eval_count` to [`Usage`]. Ollama reports only
/// the input token count; nothing else is derived from it.
fn usage_from_prompt_eval_count(count: Option<u32>) -> Usage {
    Usage {
        prompt_tokens: count,
        ..Usage::EMPTY
    }
}

fn normalize_embeddings(expected: usize, dimensions: usize, embeddings: Vec<Vec<f32>>) -> Result<Vec<Vec<f32>>> {
    if embeddings.len() != expected {
        return Err(Error::EmbeddingResponse {
            provider: PROVIDER,
            reason: format!(
                "response contained {} embeddings for {expected} inputs",
                embeddings.len()
            ),
        });
    }

    for embedding in &embeddings {
        if embedding.len() != dimensions {
            return Err(Error::EmbeddingResponse {
                provider: PROVIDER,
                reason: format!(
                    "response dimensions {} did not match configured dimensions {dimensions}",
                    embedding.len()
                ),
            });
        }
    }

    Ok(embeddings)
}

#[derive(Debug, Serialize)]
struct EmbedRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
    truncate: bool,
}

/// The native `/api/embed` response: a positional `embeddings` array with no
/// per-item index, plus the input token count. There is no usage envelope.
#[derive(Debug, Deserialize)]
struct EmbedResponse {
    embeddings: Vec<Vec<f32>>,
    #[serde(default)]
    prompt_eval_count: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct OllamaErrorEnvelope {
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TagsResponse {
    #[serde(default)]
    models: Vec<TagsModel>,
}

#[derive(Debug, Deserialize)]
struct TagsModel {
    name: String,
    digest: String,
}

#[derive(Debug, Serialize)]
struct ShowRequest<'a> {
    model: &'a str,
}

#[derive(Debug, Deserialize)]
struct ShowResponse {
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    model_info: serde_json::Map<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::{Arc, Mutex};

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::{OllamaEmbeddingProvider, base_model, prefix_for, resolve_host, usage_from_prompt_eval_count};
    use crate::Error;
    use crate::embedding::{EmbedKind, EmbedProgress, EmbeddingProvider};
    use crate::usage::Usage;

    #[tokio::test]
    async fn embeds_single_batch_without_credentials() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "embeddings": [[0.1, 0.2, 0.3], [0.4, 0.5, 0.6]]
            })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let embeddings = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap();

        assert_eq!(embeddings, vec![vec![0.1, 0.2, 0.3], vec![0.4, 0.5, 0.6]]);
        assert_eq!(provider.model_id(), "all-minilm");
        assert_eq!(provider.dimensions(), 3);

        let requests = server.received_requests().await.unwrap();
        assert!(
            requests
                .iter()
                .all(|request| !request.headers.contains_key("authorization"))
        );
    }

    #[tokio::test]
    async fn request_sends_truncate_false() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "embeddings": [[0.1, 0.2]]
            })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["truncate"], serde_json::json!(false));
        assert_eq!(body["model"], serde_json::json!("all-minilm"));
        assert_eq!(body["input"], serde_json::json!(["alpha"]));
    }

    #[tokio::test]
    async fn auto_chunks_and_preserves_order() {
        let server = MockServer::start().await;
        let request_bodies = Arc::new(Mutex::new(Vec::new()));
        let recorded_bodies = request_bodies.clone();

        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(move |request: &Request| {
                recorded_bodies
                    .lock()
                    .unwrap()
                    .push(String::from_utf8(request.body.clone()).unwrap());

                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let inputs = body["input"].as_array().unwrap();
                let embeddings = inputs
                    .iter()
                    .map(|input| {
                        let scalar = input
                            .as_str()
                            .unwrap()
                            .trim_start_matches("text-")
                            .parse::<f32>()
                            .unwrap();
                        serde_json::json!([scalar, scalar + 0.5])
                    })
                    .collect::<Vec<_>>();

                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "embeddings": embeddings }))
            })
            .expect(2)
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 2)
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
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "embeddings": [[0.1, 0.2]]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 2)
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
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "error": "input length exceeds maximum context length"
            })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 3)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "Ollama",
                status: 500,
                message
            } if message == "input length exceeds maximum context length"
        ));
    }

    #[tokio::test]
    async fn rejects_wrong_embedding_count() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "embeddings": [[0.1, 0.2]]
            })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::EmbeddingResponse { provider: "Ollama", .. }));
    }

    #[tokio::test]
    async fn rejects_wrong_dimensions() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "embeddings": [[0.1]]
            })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();

        let error = provider.embed(&["alpha"], EmbedKind::Document, None).await.unwrap_err();
        assert!(matches!(error, Error::EmbeddingResponse { provider: "Ollama", .. }));
    }

    async fn embed_and_capture_input(model: &str, texts: &[&str], kind: EmbedKind) -> serde_json::Value {
        let server = MockServer::start().await;
        let embeddings = texts.iter().map(|_| serde_json::json!([0.1, 0.2])).collect::<Vec<_>>();
        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "embeddings": embeddings })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder(model, 2)
            .with_base_url(server.uri())
            .build()
            .unwrap();
        provider.embed(texts, kind, None).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        body["input"].clone()
    }

    #[tokio::test]
    async fn document_kind_prefixes_asymmetric_model_inputs() {
        let input = embed_and_capture_input("nomic-embed-text", &["alpha", "beta"], EmbedKind::Document).await;
        assert_eq!(
            input,
            serde_json::json!(["search_document: alpha", "search_document: beta"])
        );
    }

    #[tokio::test]
    async fn query_kind_prefixes_asymmetric_model_inputs() {
        let input = embed_and_capture_input("nomic-embed-text", &["alpha"], EmbedKind::Query).await;
        assert_eq!(input, serde_json::json!(["search_query: alpha"]));
    }

    #[tokio::test]
    async fn tagged_model_name_still_prefixes() {
        let input = embed_and_capture_input("nomic-embed-text:v1.5", &["alpha"], EmbedKind::Document).await;
        assert_eq!(input, serde_json::json!(["search_document: alpha"]));
    }

    #[tokio::test]
    async fn unknown_model_sends_inputs_unmodified() {
        let input = embed_and_capture_input("all-minilm", &["alpha"], EmbedKind::Query).await;
        assert_eq!(input, serde_json::json!(["alpha"]));
    }

    #[test]
    fn base_model_strips_tag() {
        assert_eq!(base_model("nomic-embed-text"), "nomic-embed-text");
        assert_eq!(base_model("nomic-embed-text:v1.5"), "nomic-embed-text");
        assert_eq!(base_model("qwen3-embedding:0.6b"), "qwen3-embedding");
    }

    #[test]
    fn prefix_table_covers_known_asymmetric_models() {
        assert_eq!(
            prefix_for("nomic-embed-text", EmbedKind::Document),
            Some("search_document: ")
        );
        assert_eq!(prefix_for("nomic-embed-text", EmbedKind::Query), Some("search_query: "));
        assert_eq!(
            prefix_for("embeddinggemma", EmbedKind::Document),
            Some("title: none | text: ")
        );
        assert_eq!(
            prefix_for("embeddinggemma", EmbedKind::Query),
            Some("task: search result | query: ")
        );
        assert_eq!(prefix_for("bge-m3", EmbedKind::Document), None);
        assert_eq!(prefix_for("bge-m3", EmbedKind::Query), None);
    }

    #[test]
    fn usage_maps_only_prompt_tokens() {
        let usage = usage_from_prompt_eval_count(Some(42));
        assert_eq!(
            usage,
            Usage {
                prompt_tokens: Some(42),
                completion_tokens: None,
                total_tokens: None,
                cached_prompt_tokens: None,
                reasoning_tokens: None,
            }
        );
    }

    #[test]
    fn usage_preserves_missing_count_as_empty() {
        assert_eq!(usage_from_prompt_eval_count(None), Usage::EMPTY);
    }

    #[tokio::test]
    async fn embed_emits_usage_event_with_only_prompt_tokens() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/embed"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "embeddings": [[0.1, 0.2]],
                "prompt_eval_count": 7
            })))
            .mount(&server)
            .await;

        let provider = OllamaEmbeddingProvider::builder("all-minilm", 2)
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
        assert_eq!(event.str("provider"), Some("ollama"));
        assert_eq!(event.str("model"), Some("all-minilm"));
        assert_eq!(event.str("operation"), Some("embed"));
        assert_eq!(event.u64("prompt_tokens"), Some(7));
        assert!(!event.has("completion_tokens"));
        assert!(!event.has("total_tokens"));
        assert!(!event.has("cached_prompt_tokens"));
        assert!(!event.has("reasoning_tokens"));
    }

    #[tokio::test]
    async fn fetch_model_digest_returns_digest_for_latest_tagged_listing() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "models": [
                    {"name": "all-minilm:latest", "digest": "aaa111"},
                    {"name": "nomic-embed-text:latest", "digest": "bbb222"}
                ]
            })))
            .mount(&server)
            .await;

        let digest = super::fetch_model_digest(&server.uri(), "nomic-embed-text")
            .await
            .unwrap();
        assert_eq!(digest, "bbb222");
    }

    #[tokio::test]
    async fn fetch_model_digest_matches_explicit_tag_exactly() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "models": [
                    {"name": "qwen3-embedding:0.6b", "digest": "ccc333"}
                ]
            })))
            .mount(&server)
            .await;

        let digest = super::fetch_model_digest(&server.uri(), "qwen3-embedding:0.6b")
            .await
            .unwrap();
        assert_eq!(digest, "ccc333");
    }

    #[tokio::test]
    async fn fetch_model_digest_rejects_unpulled_model() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({ "models": [] })))
            .mount(&server)
            .await;

        let error = super::fetch_model_digest(&server.uri(), "nomic-embed-text")
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            Error::InvalidEmbeddingConfig { provider: "Ollama", reason }
                if reason.contains("not pulled") && reason.contains("ollama pull nomic-embed-text")
        ));
    }

    #[tokio::test]
    async fn fetch_model_digest_reports_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "error": "registry unavailable"
            })))
            .mount(&server)
            .await;

        let error = super::fetch_model_digest(&server.uri(), "all-minilm")
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "Ollama",
                status: 500,
                message
            } if message == "registry unavailable"
        ));
    }

    #[tokio::test]
    async fn show_model_parses_capabilities_and_context_length() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/show"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "capabilities": ["completion", "embedding"],
                "model_info": {
                    "general.architecture": "nomic-bert",
                    "nomic-bert.context_length": 2048,
                    "nomic-bert.embedding_length": 768
                }
            })))
            .mount(&server)
            .await;

        let info = super::show_model(&server.uri(), "nomic-embed-text").await.unwrap();
        assert_eq!(info.capabilities, vec!["completion", "embedding"]);
        assert_eq!(info.context_length, Some(2048));

        let requests = server.received_requests().await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(body["model"], serde_json::json!("nomic-embed-text"));
    }

    #[tokio::test]
    async fn show_model_tolerates_missing_metadata() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/show"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;

        let info = super::show_model(&server.uri(), "all-minilm").await.unwrap();
        assert!(info.capabilities.is_empty());
        assert_eq!(info.context_length, None);
    }

    #[tokio::test]
    async fn show_model_reports_api_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/show"))
            .respond_with(ResponseTemplate::new(404).set_body_json(serde_json::json!({
                "error": "model 'missing' not found"
            })))
            .mount(&server)
            .await;

        let error = super::show_model(&server.uri(), "missing").await.unwrap_err();
        assert!(matches!(
            error,
            Error::EmbeddingApi {
                provider: "Ollama",
                status: 404,
                message
            } if message == "model 'missing' not found"
        ));
    }

    #[test]
    fn model_name_matching_follows_ollama_normalization() {
        assert!(super::model_name_matches("all-minilm:latest", "all-minilm"));
        assert!(super::model_name_matches("all-minilm:latest", "all-minilm:latest"));
        assert!(super::model_name_matches(
            "qwen3-embedding:0.6b",
            "qwen3-embedding:0.6b"
        ));
        assert!(!super::model_name_matches("qwen3-embedding:0.6b", "qwen3-embedding"));
        assert!(!super::model_name_matches("all-minilm:latest", "all-minilm:v2"));
    }

    #[test]
    fn resolve_host_matches_ollama_parsing_rules() {
        let cases = [
            (None, "http://localhost:11434"),
            (Some(""), "http://localhost:11434"),
            (Some("   "), "http://localhost:11434"),
            (Some("example.test"), "http://example.test:11434"),
            (Some("example.test:9999"), "http://example.test:9999"),
            (Some(":9999"), "http://localhost:9999"),
            (Some("http://example.test"), "http://example.test:80"),
            (Some("https://example.test"), "https://example.test:443"),
            (Some("http://example.test:8080"), "http://example.test:8080"),
            (Some("https://example.test:8443/"), "https://example.test:8443"),
            (Some("example.test:9999/some/path"), "http://example.test:9999"),
            (Some("[::1]:9999"), "http://[::1]:9999"),
            (Some("::1"), "http://[::1]:11434"),
        ];
        for (input, expected) in cases {
            assert_eq!(resolve_host(input), expected, "input {input:?}");
        }
    }
}
