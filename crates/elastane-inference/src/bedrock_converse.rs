//! Shared plumbing for structured extraction over the AWS Bedrock Converse API.
//!
//! Converse is a different SDK operation from the embedding side's
//! `invoke_model`, with a different structured-output mechanism: it exposes no
//! OpenAI-style `response_format` knob, so the only API-level way to obtain
//! structured JSON is *forced tool use*. This module defines a tool whose input
//! schema is the target JSON shape, forces it through `toolConfig` +
//! `toolChoice`, reads the returned tool-use block, and deserializes its input
//! into the requested type. A response with no tool-use block, or an input that
//! does not deserialize, fails loudly rather than returning a silent default.
//!
//! `BedrockExtractionProvider` and `BedrockFactVerifier` sit on top of this
//! helper, each forcing its own tool — the `ExtractionResult` shape for
//! `extract`, the `{verdict, confidence}` shape for `verify`. The `bedrock` arm
//! that constructs them behind the extraction-config surface wires in as a
//! follow-up; some construction paths (`from_default_chain`) stay unreferenced
//! within the crate until then.
#![allow(dead_code)]

use std::sync::Arc;

use async_trait::async_trait;
use aws_sdk_bedrockruntime::types::{
    AnyToolChoice, ContentBlock, ConversationRole, ConverseOutput, Message, SystemContentBlock, TokenUsage, Tool,
    ToolChoice, ToolConfiguration, ToolInputSchema, ToolSpecification,
};
use aws_smithy_types::{Document, Number};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::extraction::{ExtractionContext, ExtractionProvider, ExtractionResult};
use crate::usage::{PROVIDER_BEDROCK, Usage, emit_usage};
use crate::verifier::{FactJudgment, FactVerdict, FactVerifier};
use crate::{Error, Result};

type DynConverseInvoker = dyn ConverseInvoker + Send + Sync;

/// One forced tool call: the system/user turn plus the tool the model is
/// required to invoke, whose `input_schema` describes the JSON shape to return.
struct ConverseToolCall {
    system: String,
    user: String,
    tool_name: &'static str,
    tool_description: &'static str,
    input_schema: serde_json::Value,
}

/// Decoupled view of a Converse response: the tool-use blocks the model emitted
/// (each a tool name plus its input as JSON) and the token usage. Keeping this
/// separate from the AWS output types lets tests drive the response-handling
/// contract without constructing SDK types.
struct ConverseReply {
    tool_uses: Vec<ConverseToolUse>,
    usage: Usage,
}

/// A single tool-use block from a Converse response.
struct ConverseToolUse {
    name: String,
    input: serde_json::Value,
}

/// Transport seam for the Converse operation. The real implementation forwards
/// to the AWS SDK; tests substitute a stub so no network or credentials are
/// touched.
#[async_trait]
trait ConverseInvoker {
    async fn converse(&self, model_id: &str, call: ConverseToolCall) -> Result<ConverseReply>;
}

#[async_trait]
impl ConverseInvoker for aws_sdk_bedrockruntime::Client {
    async fn converse(&self, model_id: &str, call: ConverseToolCall) -> Result<ConverseReply> {
        let schema = ToolInputSchema::Json(json_to_document(call.input_schema));
        let spec = ToolSpecification::builder()
            .name(call.tool_name)
            .description(call.tool_description)
            .input_schema(schema)
            .build()
            .map_err(|err| Error::InvalidExtractionConfig {
                reason: format!("failed to build Bedrock tool specification: {err}"),
            })?;
        // A single tool plus `any` forces the model to call that one tool on any
        // tool-capable model, without depending on specific-tool-choice support.
        let tool_config = ToolConfiguration::builder()
            .tools(Tool::ToolSpec(spec))
            .tool_choice(ToolChoice::Any(AnyToolChoice::builder().build()))
            .build()
            .map_err(|err| Error::InvalidExtractionConfig {
                reason: format!("failed to build Bedrock tool configuration: {err}"),
            })?;
        let message = Message::builder()
            .role(ConversationRole::User)
            .content(ContentBlock::Text(call.user))
            .build()
            .map_err(|err| Error::InvalidExtractionConfig {
                reason: format!("failed to build Bedrock user message: {err}"),
            })?;

        let output = self
            .converse()
            .model_id(model_id)
            .system(SystemContentBlock::Text(call.system))
            .messages(message)
            .tool_config(tool_config)
            .send()
            .await
            .map_err(|err| Error::ExtractionApi {
                // The high-level AWS SDK error hides service-specific status
                // behind generic types; keep retry behavior conservative.
                status: 500,
                message: err.to_string(),
            })?;

        Ok(reply_from_output(output))
    }
}

/// AWS Bedrock Converse client for forced-tool-use structured extraction.
#[derive(Clone)]
struct BedrockConverse {
    invoker: Arc<DynConverseInvoker>,
    model: String,
    region: Option<String>,
}

impl BedrockConverse {
    /// Builds a client from the default AWS credential chain (env vars, shared
    /// config files, IAM roles, SSO). The chain also supplies the region label
    /// rendered on the extract/verify spans. Async because the chain load is async.
    async fn from_default_chain(model: impl Into<String>) -> Result<BedrockConverse> {
        let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let region = config.region().map(|r| r.as_ref().to_owned());
        Self::from_client(aws_sdk_bedrockruntime::Client::new(&config), model, region)
    }

    /// Builds a client from a preconfigured Bedrock Runtime client and an
    /// optional region label. `region` rides the span so dashboards can apply
    /// the right per-region rate; `None` resolves to `"unknown"`.
    fn from_client(
        client: aws_sdk_bedrockruntime::Client,
        model: impl Into<String>,
        region: Option<String>,
    ) -> Result<BedrockConverse> {
        build_converse(Arc::new(client), model.into(), region)
    }

    #[cfg(test)]
    fn from_invoker(
        invoker: impl ConverseInvoker + Send + Sync + 'static,
        model: impl Into<String>,
        region: Option<String>,
    ) -> Result<BedrockConverse> {
        build_converse(Arc::new(invoker), model.into(), region)
    }

    /// Model identifier this client targets.
    fn model_id(&self) -> &str {
        &self.model
    }

    /// Runs one forced tool call and deserializes the returned tool-use input
    /// into `T`. Fails loudly when the model returns no tool-use block for the
    /// forced tool, or when the block's input does not deserialize.
    #[tracing::instrument(
        level = "info",
        skip_all,
        name = "bedrock_converse",
        fields(provider = "bedrock", model = %self.model, operation, region = self.region.as_deref().unwrap_or("unknown"))
    )]
    async fn converse_tool<T: DeserializeOwned>(&self, call: ConverseToolCall, operation: &'static str) -> Result<T> {
        let tool_name = call.tool_name;
        let reply = self.invoker.converse(&self.model, call).await?;
        emit_usage(PROVIDER_BEDROCK, &self.model, operation, reply.usage);

        let tool_use = reply
            .tool_uses
            .into_iter()
            .find(|tool_use| tool_use.name == tool_name)
            .ok_or_else(|| Error::ExtractionResponse {
                reason: format!("Bedrock Converse response contained no tool-use block for tool `{tool_name}`"),
            })?;

        serde_json::from_value(tool_use.input).map_err(|err| Error::ExtractionResponse {
            reason: format!("Bedrock tool-use input for `{tool_name}` was not valid {operation} JSON: {err}"),
        })
    }
}

fn build_converse(invoker: Arc<DynConverseInvoker>, model: String, region: Option<String>) -> Result<BedrockConverse> {
    if model.trim().is_empty() {
        return Err(Error::InvalidExtractionConfig {
            reason: "model must not be empty".to_owned(),
        });
    }
    Ok(BedrockConverse { invoker, model, region })
}

/// Bedrock extraction provider driving fact/entity/relation extraction through
/// the Converse API's forced tool use. Deserialize mismatches and missing
/// tool-use blocks surface loudly from the shared [`BedrockConverse`] helper.
#[derive(Clone)]
pub struct BedrockExtractionProvider {
    converse: BedrockConverse,
}

impl BedrockExtractionProvider {
    /// Builds a provider from the default AWS credential chain (env vars, shared
    /// config files, IAM roles, SSO), which also supplies the region label on
    /// the extract span. Async because the chain load is async.
    pub async fn from_default_chain(model: impl Into<String>) -> Result<BedrockExtractionProvider> {
        Ok(BedrockExtractionProvider {
            converse: BedrockConverse::from_default_chain(model).await?,
        })
    }

    #[cfg(test)]
    fn from_invoker(
        invoker: impl ConverseInvoker + Send + Sync + 'static,
        model: impl Into<String>,
        region: Option<String>,
    ) -> Result<BedrockExtractionProvider> {
        Ok(BedrockExtractionProvider {
            converse: BedrockConverse::from_invoker(invoker, model, region)?,
        })
    }
}

#[async_trait]
impl ExtractionProvider for BedrockExtractionProvider {
    #[tracing::instrument(
        level = "info",
        skip_all,
        name = "extract",
        fields(provider = "bedrock", model = %self.converse.model_id(), memory_type = context.memory_type.as_prompt_label(), text_len = text.len())
    )]
    async fn extract(&self, text: &str, context: &ExtractionContext) -> Result<ExtractionResult> {
        if text.trim().is_empty() {
            return Err(Error::EmptyExtractionInput);
        }

        let call = ConverseToolCall {
            system: context.prompt(),
            user: format!(
                "memory_type: {}\ntext:\n{}",
                context.memory_type.as_prompt_label(),
                text
            ),
            tool_name: EXTRACTION_TOOL_NAME,
            tool_description: "Record the facts, entities, and relations extracted from the user text.",
            input_schema: extraction_input_schema(),
        };

        self.converse.converse_tool(call, "extract").await
    }
}

/// Bedrock fact verifier: an LLM-as-judge classifying whether two fact
/// statements assert the same proposition, forcing the `{verdict, confidence}`
/// tool over the same Converse helper as extraction.
#[derive(Clone)]
pub struct BedrockFactVerifier {
    converse: BedrockConverse,
}

impl BedrockFactVerifier {
    /// Builds a verifier from the default AWS credential chain, mirroring
    /// [`BedrockExtractionProvider::from_default_chain`].
    pub async fn from_default_chain(model: impl Into<String>) -> Result<BedrockFactVerifier> {
        Ok(BedrockFactVerifier {
            converse: BedrockConverse::from_default_chain(model).await?,
        })
    }

    #[cfg(test)]
    fn from_invoker(
        invoker: impl ConverseInvoker + Send + Sync + 'static,
        model: impl Into<String>,
        region: Option<String>,
    ) -> Result<BedrockFactVerifier> {
        Ok(BedrockFactVerifier {
            converse: BedrockConverse::from_invoker(invoker, model, region)?,
        })
    }
}

#[async_trait]
impl FactVerifier for BedrockFactVerifier {
    async fn verify(&self, a: &str, b: &str) -> Result<FactJudgment> {
        if a.trim().is_empty() || b.trim().is_empty() {
            return Err(Error::EmptyExtractionInput);
        }

        let call = ConverseToolCall {
            system: VERIFIER_PROMPT.to_owned(),
            user: format!("statement A:\n{a}\n\nstatement B:\n{b}"),
            tool_name: VERDICT_TOOL_NAME,
            tool_description: "Record the verdict comparing the two statements and the confidence in it.",
            input_schema: verdict_input_schema(),
        };

        let parsed: VerdictResponse = self.converse.converse_tool(call, "verify").await?;

        Ok(FactJudgment::new(
            FactVerdict::from_label(&parsed.verdict),
            parsed.confidence,
        ))
    }
}

/// The judge's verdict payload, forced through the `record_verdict` tool. A
/// missing `verdict` parses to the empty string (mapped to `Ambiguous`); a
/// missing `confidence` defaults to `0.0`, the most conservative value under the
/// under-merge bias.
#[derive(Debug, Deserialize)]
struct VerdictResponse {
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    confidence: f64,
}

const EXTRACTION_TOOL_NAME: &str = "record_extraction";
const VERDICT_TOOL_NAME: &str = "record_verdict";

/// System prompt instructing the judge to classify two fact statements. The four
/// labels match [`FactVerdict`]; `ambiguous` is the explicit escape for
/// uncertainty. Forced tool use enforces the JSON shape, so the prompt only
/// carries the label and confidence semantics.
const VERIFIER_PROMPT: &str = "You compare two factual statements and decide whether they assert the same proposition. verdict is one of: \"same\" (both assert the same proposition, including paraphrases), \"contradiction\" (one negates or conflicts with the other), \"unrelated\" (different propositions), \"ambiguous\" (you cannot tell). confidence is a number from 0 to 1 expressing how certain you are of the verdict. Treat a statement and its negation as a contradiction, never as the same.";

/// JSON schema for the extraction tool's input, mirroring [`ExtractionResult`]:
/// required `facts` / `entities` / `relations` arrays over the `Fact`, `Entity`,
/// and `Relation` shapes.
fn extraction_input_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "facts": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": { "text": { "type": "string" } },
                    "required": ["text"]
                }
            },
            "entities": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "entity_type": { "type": "string" }
                    },
                    "required": ["name", "entity_type"]
                }
            },
            "relations": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "target": { "type": "string" },
                        "relation_type": { "type": "string" }
                    },
                    "required": ["source", "target", "relation_type"]
                }
            }
        },
        "required": ["facts", "entities", "relations"]
    })
}

/// JSON schema for the verdict tool's input: a verdict label constrained to the
/// four [`FactVerdict`] variants and a confidence number.
fn verdict_input_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["same", "contradiction", "unrelated", "ambiguous"]
            },
            "confidence": { "type": "number" }
        },
        "required": ["verdict", "confidence"]
    })
}

/// Reduces an AWS Converse output to the decoupled reply: every tool-use block
/// in the assistant message, plus the token usage.
fn reply_from_output(output: aws_sdk_bedrockruntime::operation::converse::ConverseOutput) -> ConverseReply {
    let usage = output.usage().map(usage_from_token_usage).unwrap_or(Usage::EMPTY);

    let mut tool_uses = Vec::new();
    if let Some(ConverseOutput::Message(message)) = output.output() {
        for block in message.content() {
            if let Ok(tool_use) = block.as_tool_use() {
                tool_uses.push(ConverseToolUse {
                    name: tool_use.name().to_owned(),
                    input: document_to_json(tool_use.input()),
                });
            }
        }
    }

    ConverseReply { tool_uses, usage }
}

/// Maps a Bedrock `TokenUsage` block to the workspace usage shape. Converse
/// reports required input/output/total counts and an optional cache-read
/// subset; it reports no separate reasoning count.
fn usage_from_token_usage(token_usage: &TokenUsage) -> Usage {
    Usage {
        prompt_tokens: Some(token_usage.input_tokens().max(0) as u32),
        completion_tokens: Some(token_usage.output_tokens().max(0) as u32),
        total_tokens: Some(token_usage.total_tokens().max(0) as u32),
        cached_prompt_tokens: token_usage.cache_read_input_tokens().map(|value| value.max(0) as u32),
        reasoning_tokens: None,
    }
}

/// Converts a `serde_json::Value` to the AWS SDK `Document` used by tool input
/// schemas. The SDK does not re-export `Document` through `primitives` and its
/// serde support is gated behind an unstable cfg, so the conversion is explicit.
fn json_to_document(value: serde_json::Value) -> Document {
    match value {
        serde_json::Value::Null => Document::Null,
        serde_json::Value::Bool(b) => Document::Bool(b),
        serde_json::Value::Number(number) => Document::Number(json_number_to_document(&number)),
        serde_json::Value::String(s) => Document::String(s),
        serde_json::Value::Array(items) => Document::Array(items.into_iter().map(json_to_document).collect()),
        serde_json::Value::Object(map) => {
            Document::Object(map.into_iter().map(|(k, v)| (k, json_to_document(v))).collect())
        }
    }
}

fn json_number_to_document(number: &serde_json::Number) -> Number {
    if let Some(value) = number.as_u64() {
        Number::PosInt(value)
    } else if let Some(value) = number.as_i64() {
        Number::NegInt(value)
    } else {
        Number::Float(number.as_f64().unwrap_or(0.0))
    }
}

/// Converts an AWS SDK `Document` (a tool-use block's input) back to a
/// `serde_json::Value` for deserialization into the target type.
fn document_to_json(document: &Document) -> serde_json::Value {
    match document {
        Document::Null => serde_json::Value::Null,
        Document::Bool(b) => serde_json::Value::Bool(*b),
        Document::Number(number) => document_number_to_json(number),
        Document::String(s) => serde_json::Value::String(s.clone()),
        Document::Array(items) => serde_json::Value::Array(items.iter().map(document_to_json).collect()),
        Document::Object(map) => {
            serde_json::Value::Object(map.iter().map(|(k, v)| (k.clone(), document_to_json(v))).collect())
        }
    }
}

fn document_number_to_json(number: &Number) -> serde_json::Value {
    match number {
        Number::PosInt(value) => serde_json::Value::Number((*value).into()),
        Number::NegInt(value) => serde_json::Value::Number((*value).into()),
        Number::Float(value) => serde_json::Number::from_f64(*value)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;
    use serde::Deserialize;
    use serde_json::json;

    use super::{
        BedrockConverse, BedrockExtractionProvider, BedrockFactVerifier, ConverseInvoker, ConverseReply,
        ConverseToolCall, ConverseToolUse, document_to_json, json_to_document,
    };
    use crate::extraction::{
        Entity, ExtractionContext, ExtractionProvider, ExtractionResult, Fact, MemoryType, Relation,
    };
    use crate::usage::Usage;
    use crate::verifier::{FactVerdict, FactVerifier};
    use crate::{Error, Result};

    /// Minimal target type, kept independent of the extraction/verdict shapes so
    /// these tests cover only the helper's response-handling contract.
    #[derive(Debug, Deserialize, PartialEq)]
    struct Probe {
        value: String,
    }

    struct StubConverseInvoker {
        replies: Mutex<Vec<Result<ConverseReply>>>,
        models: Mutex<Vec<String>>,
    }

    impl StubConverseInvoker {
        fn with_replies(replies: Vec<Result<ConverseReply>>) -> Self {
            Self {
                replies: Mutex::new(replies),
                models: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl ConverseInvoker for StubConverseInvoker {
        async fn converse(&self, model_id: &str, _call: ConverseToolCall) -> Result<ConverseReply> {
            self.models.lock().unwrap().push(model_id.to_owned());
            self.replies.lock().unwrap().remove(0)
        }
    }

    fn probe_call() -> ConverseToolCall {
        ConverseToolCall {
            system: "system prompt".to_owned(),
            user: "user text".to_owned(),
            tool_name: "probe",
            tool_description: "returns a probe value",
            input_schema: json!({ "type": "object" }),
        }
    }

    fn reply_with_tool(name: &str, input: serde_json::Value, usage: Usage) -> ConverseReply {
        ConverseReply {
            tool_uses: vec![ConverseToolUse {
                name: name.to_owned(),
                input,
            }],
            usage,
        }
    }

    #[tokio::test]
    async fn converse_tool_returns_deserialized_input() {
        let invoker = StubConverseInvoker::with_replies(vec![Ok(reply_with_tool(
            "probe",
            json!({ "value": "ok" }),
            Usage::EMPTY,
        ))]);
        let converse = BedrockConverse::from_invoker(invoker, "model-x", None).expect("client");

        let probe: Probe = converse.converse_tool(probe_call(), "extract").await.unwrap();

        assert_eq!(probe, Probe { value: "ok".to_owned() });
    }

    #[tokio::test]
    async fn converse_tool_fails_loudly_without_tool_use_block() {
        let invoker = StubConverseInvoker::with_replies(vec![Ok(ConverseReply {
            tool_uses: Vec::new(),
            usage: Usage::EMPTY,
        })]);
        let converse = BedrockConverse::from_invoker(invoker, "model-x", None).expect("client");

        let error = converse
            .converse_tool::<Probe>(probe_call(), "extract")
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            Error::ExtractionResponse { reason } if reason.contains("no tool-use block")
        ));
    }

    #[tokio::test]
    async fn converse_tool_fails_loudly_on_non_deserializable_input() {
        let invoker =
            StubConverseInvoker::with_replies(vec![Ok(reply_with_tool("probe", json!({ "value": 42 }), Usage::EMPTY))]);
        let converse = BedrockConverse::from_invoker(invoker, "model-x", None).expect("client");

        let error = converse
            .converse_tool::<Probe>(probe_call(), "extract")
            .await
            .unwrap_err();

        assert!(matches!(error, Error::ExtractionResponse { .. }));
    }

    #[tokio::test]
    async fn converse_tool_emits_usage_event_tagged_bedrock() {
        let usage = Usage {
            prompt_tokens: Some(10),
            completion_tokens: Some(5),
            total_tokens: Some(15),
            cached_prompt_tokens: Some(3),
            reasoning_tokens: None,
        };
        let invoker =
            StubConverseInvoker::with_replies(vec![Ok(reply_with_tool("probe", json!({ "value": "ok" }), usage))]);
        let converse = BedrockConverse::from_invoker(invoker, "model-x", None).expect("client");

        let (_result, capture) = crate::test_support::with_capture(|_| async {
            let _: Probe = converse.converse_tool(probe_call(), "extract").await.unwrap();
        })
        .await;

        let events = capture.events();
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.str("provider"), Some("bedrock"));
        assert_eq!(event.str("model"), Some("model-x"));
        assert_eq!(event.str("operation"), Some("extract"));
        assert_eq!(event.u64("prompt_tokens"), Some(10));
        assert_eq!(event.u64("completion_tokens"), Some(5));
        assert_eq!(event.u64("total_tokens"), Some(15));
        assert_eq!(event.u64("cached_prompt_tokens"), Some(3));
        assert!(!event.has("reasoning_tokens"));
    }

    #[test]
    fn empty_model_is_rejected() {
        let invoker = StubConverseInvoker::with_replies(Vec::new());
        let error = BedrockConverse::from_invoker(invoker, "  ", None).err().unwrap();
        assert!(matches!(error, Error::InvalidExtractionConfig { .. }));
    }

    #[test]
    fn json_document_round_trip_preserves_structure() {
        let value = json!({
            "string": "text",
            "positive": 7,
            "negative": -3,
            "float": 1.5,
            "boolean": true,
            "null": null,
            "array": [1, "two", false, null],
            "nested": { "key": "value" }
        });

        let round_tripped = document_to_json(&json_to_document(value.clone()));

        assert_eq!(round_tripped, value);
    }

    fn stub_with(reply: ConverseReply) -> StubConverseInvoker {
        StubConverseInvoker::with_replies(vec![Ok(reply)])
    }

    #[tokio::test]
    async fn extract_returns_parsed_result() {
        let invoker = stub_with(reply_with_tool(
            "record_extraction",
            json!({
                "facts": [{ "text": "Rust is used" }],
                "entities": [{ "name": "Rust", "entity_type": "language" }],
                "relations": [{ "source": "Rust", "target": "used", "relation_type": "describes" }]
            }),
            Usage::EMPTY,
        ));
        let provider = BedrockExtractionProvider::from_invoker(invoker, "model-x", None).expect("provider");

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
    async fn extract_rejects_empty_input() {
        let invoker = StubConverseInvoker::with_replies(Vec::new());
        let provider = BedrockExtractionProvider::from_invoker(invoker, "model-x", None).expect("provider");

        let error = provider
            .extract("   ", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::EmptyExtractionInput));
    }

    #[tokio::test]
    async fn extract_fails_loudly_on_malformed_tool_use() {
        // `entities` is a string rather than the expected array, so the tool-use
        // input does not deserialize into `ExtractionResult`.
        let invoker = stub_with(reply_with_tool(
            "record_extraction",
            json!({ "facts": [], "entities": "bad", "relations": [] }),
            Usage::EMPTY,
        ));
        let provider = BedrockExtractionProvider::from_invoker(invoker, "model-x", None).expect("provider");

        let error = provider
            .extract("Rust is used", &ExtractionContext::new(MemoryType::Semantic))
            .await
            .unwrap_err();

        assert!(matches!(error, Error::ExtractionResponse { .. }));
    }

    #[tokio::test]
    async fn verify_returns_judgment() {
        let invoker = stub_with(reply_with_tool(
            "record_verdict",
            json!({ "verdict": "same", "confidence": 0.92 }),
            Usage::EMPTY,
        ));
        let verifier = BedrockFactVerifier::from_invoker(invoker, "model-x", None).expect("verifier");

        let judgment = verifier
            .verify("Postgres uses MVCC", "Postgres handles concurrency with MVCC")
            .await
            .unwrap();

        assert_eq!(judgment.verdict, FactVerdict::Same);
        assert_eq!(judgment.confidence, 0.92);
    }

    #[tokio::test]
    async fn verify_rejects_empty_input() {
        let invoker = StubConverseInvoker::with_replies(Vec::new());
        let verifier = BedrockFactVerifier::from_invoker(invoker, "model-x", None).expect("verifier");

        let error = verifier.verify("   ", "something").await.unwrap_err();

        assert!(matches!(error, Error::EmptyExtractionInput));
    }

    #[tokio::test]
    async fn verify_maps_unknown_label_and_clamps_confidence() {
        let invoker = stub_with(reply_with_tool(
            "record_verdict",
            json!({ "verdict": "maybe-same", "confidence": 1.7 }),
            Usage::EMPTY,
        ));
        let verifier = BedrockFactVerifier::from_invoker(invoker, "model-x", None).expect("verifier");

        let judgment = verifier.verify("a", "b").await.unwrap();

        assert_eq!(judgment.verdict, FactVerdict::Ambiguous);
        assert_eq!(judgment.confidence, 1.0);
    }

    #[tokio::test]
    async fn verify_fails_loudly_on_malformed_tool_use() {
        // `confidence` is a string rather than a number, so the tool-use input
        // does not deserialize into the verdict shape.
        let invoker = stub_with(reply_with_tool(
            "record_verdict",
            json!({ "verdict": "same", "confidence": "high" }),
            Usage::EMPTY,
        ));
        let verifier = BedrockFactVerifier::from_invoker(invoker, "model-x", None).expect("verifier");

        let error = verifier.verify("a", "b").await.unwrap_err();

        assert!(matches!(error, Error::ExtractionResponse { .. }));
    }
}
