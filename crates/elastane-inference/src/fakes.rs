//! Deterministic, hermetic test doubles for embedding and extraction providers.
//!
//! Gated behind the `test-fakes` cargo feature so they are compile-time
//! excluded from release binaries.

use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::embedding::{EmbedKind, EmbedProgress, EmbeddingProvider, ProgressCallback};
use crate::extraction::{ExtractionContext, ExtractionProvider, ExtractionResult};
use crate::verifier::{FactJudgment, FactVerdict, FactVerifier};
use crate::{Error, Result};

const FAKE_EMBEDDING_MODEL_ID: &str = "fake-embedding";

/// Deterministic embedding provider for tests.
///
/// Returns hash-derived vectors of the configured dimension. The same input
/// always produces the same vector, across runs and across processes; distinct
/// inputs produce distinct vectors with overwhelming probability.
#[derive(Clone, Debug)]
pub struct FakeEmbeddingProvider {
    model_id: String,
    dimensions: usize,
    seen_kinds: Arc<Mutex<Vec<EmbedKind>>>,
}

impl FakeEmbeddingProvider {
    /// Creates a fake embedding provider with the configured vector dimension.
    pub fn new(dimensions: usize) -> Self {
        Self {
            model_id: FAKE_EMBEDDING_MODEL_ID.to_owned(),
            dimensions,
            seen_kinds: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns the kind each `embed` call declared, in call order. Clones
    /// share the record, so a test can keep a handle and hand a clone to the
    /// code under test.
    pub fn seen_kinds(&self) -> Vec<EmbedKind> {
        self.seen_kinds.lock().unwrap().clone()
    }

    fn embed_one(&self, text: &str) -> Vec<f32> {
        let mut hasher = Sha256::new();
        hasher.update(text.as_bytes());
        let digest = hasher.finalize();

        let mut vector = Vec::with_capacity(self.dimensions);
        for index in 0..self.dimensions {
            let byte = digest[index % digest.len()];
            vector.push((byte as f32 - 127.5) / 127.5);
        }
        vector
    }
}

#[async_trait]
impl EmbeddingProvider for FakeEmbeddingProvider {
    async fn embed(
        &self,
        texts: &[&str],
        kind: EmbedKind,
        progress: Option<&ProgressCallback>,
    ) -> Result<Vec<Vec<f32>>> {
        if texts.is_empty() {
            return Err(Error::EmptyInput);
        }

        self.seen_kinds.lock().unwrap().push(kind);
        let vectors: Vec<Vec<f32>> = texts.iter().map(|text| self.embed_one(text)).collect();

        if let Some(callback) = progress {
            if let ControlFlow::Break(()) = callback(EmbedProgress {
                completed: texts.len(),
                total: texts.len(),
            }) {
                return Err(Error::Cancelled);
            }
        }

        Ok(vectors)
    }

    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn dimensions(&self) -> usize {
        self.dimensions
    }
}

/// Extraction provider that returns an empty [`ExtractionResult`].
///
/// Sufficient for cross-crate wiring tests; subsystem content tests live
/// elsewhere per the e2e scope guard.
#[derive(Clone, Debug, Default)]
pub struct FakeExtractionProvider;

#[async_trait]
impl ExtractionProvider for FakeExtractionProvider {
    async fn extract(&self, _text: &str, _context: &ExtractionContext) -> Result<ExtractionResult> {
        Ok(ExtractionResult::default())
    }
}

/// Deterministic fact verifier for tests, classifying a pair from surface
/// structure alone so tests can craft inputs that drive each verdict:
///
/// - equal (case-insensitive) or one a substring of the other → `Same` (0.95);
/// - else exactly one side contains the word "not" → `Contradiction` (0.9);
/// - else the two share at least one whitespace token → `Ambiguous` (0.5);
/// - else (no shared token) → `Unrelated` (0.8).
///
/// A high-confidence `Same` plus a high `min_same_confidence` threshold lets a
/// test also exercise the low-confidence-`Same` → review downgrade.
#[derive(Clone, Debug, Default)]
pub struct FakeFactVerifier;

fn tokens(text: &str) -> std::collections::HashSet<String> {
    text.to_ascii_lowercase()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

#[async_trait]
impl FactVerifier for FakeFactVerifier {
    async fn verify(&self, a: &str, b: &str) -> Result<FactJudgment> {
        let la = a.trim().to_ascii_lowercase();
        let lb = b.trim().to_ascii_lowercase();

        if la == lb || la.contains(&lb) || lb.contains(&la) {
            return Ok(FactJudgment::new(FactVerdict::Same, 0.95));
        }

        let ta = tokens(a);
        let tb = tokens(b);
        let a_negates = ta.contains("not");
        let b_negates = tb.contains("not");
        if a_negates != b_negates {
            return Ok(FactJudgment::new(FactVerdict::Contradiction, 0.9));
        }

        if ta.intersection(&tb).next().is_some() {
            Ok(FactJudgment::new(FactVerdict::Ambiguous, 0.5))
        } else {
            Ok(FactJudgment::new(FactVerdict::Unrelated, 0.8))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FakeEmbeddingProvider, FakeExtractionProvider};
    use crate::embedding::{EmbedKind, EmbeddingProvider};
    use crate::extraction::{ExtractionContext, ExtractionProvider, ExtractionResult, MemoryType};

    #[tokio::test]
    async fn embedding_is_deterministic_across_calls() {
        let provider = FakeEmbeddingProvider::new(16);
        let first = provider
            .embed(&["hello world"], EmbedKind::Document, None)
            .await
            .unwrap();
        let second = provider
            .embed(&["hello world"], EmbedKind::Document, None)
            .await
            .unwrap();
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn embedding_returns_configured_dimension() {
        let provider = FakeEmbeddingProvider::new(48);
        let vectors = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap();
        assert_eq!(vectors.len(), 2);
        assert_eq!(vectors[0].len(), 48);
        assert_eq!(vectors[1].len(), 48);
    }

    #[tokio::test]
    async fn distinct_inputs_produce_distinct_vectors() {
        let provider = FakeEmbeddingProvider::new(16);
        let vectors = provider
            .embed(&["alpha", "beta"], EmbedKind::Document, None)
            .await
            .unwrap();
        assert_ne!(vectors[0], vectors[1]);
    }

    #[tokio::test]
    async fn embedding_rejects_empty_input() {
        let provider = FakeEmbeddingProvider::new(16);
        let result = provider.embed(&[], EmbedKind::Document, None).await;
        assert!(matches!(result, Err(crate::Error::EmptyInput)));
    }

    #[tokio::test]
    async fn embedding_records_declared_kinds_across_clones() {
        let provider = FakeEmbeddingProvider::new(16);
        let clone = provider.clone();
        clone.embed(&["alpha"], EmbedKind::Document, None).await.unwrap();
        clone.embed(&["beta"], EmbedKind::Query, None).await.unwrap();
        assert_eq!(provider.seen_kinds(), vec![EmbedKind::Document, EmbedKind::Query]);
    }

    #[tokio::test]
    async fn extraction_returns_empty_result() {
        let provider = FakeExtractionProvider;
        let context = ExtractionContext::new(MemoryType::Semantic);
        let result = provider.extract("anything", &context).await.unwrap();
        assert_eq!(result, ExtractionResult::default());
    }

    #[tokio::test]
    async fn fake_verifier_classifies_by_surface_structure() {
        use crate::verifier::{FactVerdict, FactVerifier};
        let v = super::FakeFactVerifier;

        assert_eq!(v.verify("MVCC", "MVCC").await.unwrap().verdict, FactVerdict::Same);
        assert_eq!(
            v.verify("MVCC", "Postgres uses MVCC").await.unwrap().verdict,
            FactVerdict::Same
        );
        assert_eq!(
            v.verify("X is deprecated", "X is not deprecated")
                .await
                .unwrap()
                .verdict,
            FactVerdict::Contradiction
        );
        assert_eq!(
            v.verify("cats sleep often", "cats hunt mice").await.unwrap().verdict,
            FactVerdict::Ambiguous
        );
        assert_eq!(
            v.verify("alpha beta", "gamma delta").await.unwrap().verdict,
            FactVerdict::Unrelated
        );
    }
}
