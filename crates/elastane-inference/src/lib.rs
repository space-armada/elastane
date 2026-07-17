//! Async inference abstractions and backends for Elastane.
//!
//! This provides batch embedding support plus extraction support with
//! provider-backed implementations.

pub mod bedrock;
mod bedrock_converse;
mod embedding;
mod error;
mod extraction;
#[cfg(feature = "test-fakes")]
mod fakes;
pub mod mistral;
pub mod ollama;
pub mod openai;
mod rate_limit;
#[cfg(test)]
mod test_support;
pub mod usage;
mod verifier;
pub mod voyage;

pub use bedrock_converse::{BedrockExtractionProvider, BedrockFactVerifier};
pub use embedding::{
    BatchedEmbeddingProvider, EmbedKind, EmbedProgress, EmbedStream, EmbedStreamEvent, EmbeddingProvider,
    EmbeddingProviderStreamExt, ProgressCallback, embed_as_stream,
};
pub use error::{Error, Result};
pub use extraction::{
    Entity, ExtractionContext, ExtractionProvider, ExtractionResult, Fact, MemoryType, Relation, default_prompt_for,
};
#[cfg(feature = "test-fakes")]
pub use fakes::{FakeEmbeddingProvider, FakeExtractionProvider, FakeFactVerifier};
pub use rate_limit::{RateLimitConfig, RateLimited};
pub use usage::Usage;
pub use verifier::{FactJudgment, FactVerdict, FactVerifier};
