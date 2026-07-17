use std::ops::ControlFlow;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::Result;

/// Which side of a retrieval comparison an embedding input belongs to.
///
/// `Query` is only for retrieval: a short information-need probing the
/// document corpus. Similarity comparisons (like against like within the
/// stored space) declare `Document` on both sides. Providers serving
/// asymmetric models map the kind to the model's expected input format;
/// providers serving symmetric models ignore it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EmbedKind {
    /// Document-side text: stored vectors and similarity comparisons.
    Document,
    /// Query-side text: a retrieval probe against the document corpus.
    Query,
}

/// Progress update for batched embedding calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EmbedProgress {
    /// Number of texts embedded so far.
    pub completed: usize,
    /// Total number of texts requested.
    pub total: usize,
}

/// Callback invoked after each internal provider chunk completes.
pub type ProgressCallback = dyn Fn(EmbedProgress) -> ControlFlow<()> + Send + Sync;

/// Async provider for generating text embeddings.
#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    /// Embed one or more texts, preserving input ordering in the returned vectors.
    async fn embed(
        &self,
        texts: &[&str],
        kind: EmbedKind,
        progress: Option<&ProgressCallback>,
    ) -> Result<Vec<Vec<f32>>>;

    /// Returns the configured model identifier for embedding-model lock enforcement.
    fn model_id(&self) -> &str;

    /// Returns the configured embedding vector dimensions.
    fn dimensions(&self) -> usize;
}

/// Lower-level provider interface for backends that execute one embedding batch at a time.
#[async_trait]
pub trait BatchedEmbeddingProvider: EmbeddingProvider {
    /// Execute one provider-sized embedding batch.
    async fn embed_batch(&self, texts: &[&str], kind: EmbedKind) -> Result<Vec<Vec<f32>>>;

    /// Maximum number of texts supported in a single provider request.
    fn max_batch_size(&self) -> usize;
}

/// Events emitted by [`embed_as_stream`] and [`EmbeddingProviderStreamExt::embed_as_stream`].
#[derive(Debug, PartialEq)]
pub enum EmbedStreamEvent {
    /// One internal embedding batch completed.
    Progress(EmbedProgress),
    /// The full embedding call completed successfully.
    Complete(Vec<Vec<f32>>),
}

/// Concrete stream returned by embedding stream helpers.
pub type EmbedStream = UnboundedReceiverStream<Result<EmbedStreamEvent>>;

/// Spawn a task that adapts callback-based embedding progress into a stream.
pub fn embed_as_stream<P>(provider: Arc<P>, texts: Vec<String>, kind: EmbedKind) -> EmbedStream
where
    P: EmbeddingProvider + Send + Sync + 'static,
{
    let (sender, receiver) = mpsc::unbounded_channel();

    tokio::spawn(async move {
        let text_refs: Vec<&str> = texts.iter().map(String::as_str).collect();

        let progress_sender = sender.clone();
        let callback = move |update: EmbedProgress| {
            if progress_sender.send(Ok(EmbedStreamEvent::Progress(update))).is_err() {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        };

        let result = provider.embed(&text_refs, kind, Some(&callback)).await;
        match result {
            Ok(embeddings) => {
                let _ = sender.send(Ok(EmbedStreamEvent::Complete(embeddings)));
            }
            Err(error) => {
                let _ = sender.send(Err(error));
            }
        }
    });

    UnboundedReceiverStream::new(receiver)
}

/// Convenience extension for calling [`embed_as_stream`] on an `Arc` provider.
pub trait EmbeddingProviderStreamExt: EmbeddingProvider + Sized + 'static {
    /// Convert the callback-based embedding API into a stream of progress and completion events.
    fn embed_as_stream(self: Arc<Self>, texts: Vec<String>, kind: EmbedKind) -> EmbedStream {
        embed_as_stream(self, texts, kind)
    }
}

impl<T> EmbeddingProviderStreamExt for T where T: EmbeddingProvider + Send + Sync + 'static {}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;
    use std::sync::Arc;

    use async_trait::async_trait;
    use tokio_stream::StreamExt;

    use super::{
        EmbedKind, EmbedProgress, EmbedStreamEvent, EmbeddingProvider, EmbeddingProviderStreamExt, ProgressCallback,
    };
    use crate::{Error, Result};

    struct StubProvider;
    struct FailingProvider;

    #[async_trait]
    impl EmbeddingProvider for StubProvider {
        async fn embed(
            &self,
            texts: &[&str],
            _kind: EmbedKind,
            progress: Option<&ProgressCallback>,
        ) -> Result<Vec<Vec<f32>>> {
            if texts.is_empty() {
                return Err(Error::EmptyInput);
            }

            if let Some(callback) = progress {
                if let ControlFlow::Break(()) = callback(EmbedProgress {
                    completed: 1,
                    total: texts.len(),
                }) {
                    return Err(Error::Cancelled);
                }
            }

            Ok(texts.iter().map(|text| vec![text.len() as f32]).collect())
        }

        fn model_id(&self) -> &str {
            "stub-model"
        }

        fn dimensions(&self) -> usize {
            1
        }
    }

    #[async_trait]
    impl EmbeddingProvider for FailingProvider {
        async fn embed(
            &self,
            texts: &[&str],
            _kind: EmbedKind,
            progress: Option<&ProgressCallback>,
        ) -> Result<Vec<Vec<f32>>> {
            if texts.is_empty() {
                return Err(Error::EmptyInput);
            }

            if let Some(callback) = progress {
                let _ = callback(EmbedProgress {
                    completed: 1,
                    total: texts.len(),
                });
            }

            Err(Error::EmbeddingResponse {
                provider: "test",
                reason: "mock failure".to_owned(),
            })
        }

        fn model_id(&self) -> &str {
            "failing-model"
        }

        fn dimensions(&self) -> usize {
            1
        }
    }

    #[tokio::test]
    async fn stream_emits_progress_then_completion() {
        let provider = Arc::new(StubProvider);
        let mut stream = provider.embed_as_stream(vec!["alpha".to_owned(), "beta".to_owned()], EmbedKind::Document);

        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            EmbedStreamEvent::Progress(EmbedProgress { completed: 1, total: 2 })
        );
        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            EmbedStreamEvent::Complete(vec![vec![5.0], vec![4.0]])
        );
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn stream_surfaces_terminal_errors() {
        let provider = Arc::new(FailingProvider);
        let mut stream = provider.embed_as_stream(vec!["alpha".to_owned()], EmbedKind::Document);

        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            EmbedStreamEvent::Progress(EmbedProgress { completed: 1, total: 1 })
        );
        assert!(matches!(
            stream.next().await.unwrap().unwrap_err(),
            Error::EmbeddingResponse { provider: "test", reason } if reason == "mock failure"
        ));
    }
}
