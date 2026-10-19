use std::path::Path;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use elastane_protocol::{
    AnchorKindDto, DiversityPolicyDto, InternalizeRequest, InternalizeResponse, ListLayersRequest, ListLayersResponse,
    ListTiersRequest, ListTiersResponse, MemoryAddBatchRequest, MemoryAddBatchResponse, MemoryAddRequest,
    MemoryAddResponse, MemoryConfigRequest, MemoryConfigResponse, MemoryDeleteAllRequest, MemoryDeleteAllResponse,
    MemoryDeleteRequest, MemoryDeleteResponse, MemoryExtractRequest, MemoryExtractResponse, MemoryHistoryRequest,
    MemoryHistoryResponse, MemoryListRequest, MemoryListResponse, MemoryRelatedRequest, MemoryRelatedResponse,
    MemorySearchRequest, MemorySearchResponse, MemoryStatsRequest, MemoryStatsResponse, MemorySummarizeRequest,
    MemorySummarizeResponse, MemoryUpdateRequest, MemoryUpdateResponse, PerLayerFusionDto, RankedHitDto,
    SessionDestroyRequest, TextQueryDto,
};

#[cfg(test)]
use crate::transport::build_unix_client;
use crate::transport::{Transport, connect_transport, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// JSON-RPC types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: String,
    id: Option<serde_json::Value>,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn error(id: serde_json::Value, code: i64, message: String) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError { code, message }),
        }
    }
}

// ---------------------------------------------------------------------------
// MCP tool definitions
// ---------------------------------------------------------------------------

fn memory_search_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_search",
        "description": "Search across memory layers using text matching. Returns ranked results with provenance.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query text"
                },
                "k": {
                    "type": "integer",
                    "description": "Maximum number of results to return",
                    "default": 10
                },
                "tier_names": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Filter search to specific tiers (e.g. [\"user\", \"project\"]). Discover available tiers via elastane_list_tiers."
                },
                "diversity": {
                    "type": "object",
                    "properties": {
                        "lambda": {
                            "type": "number",
                            "description": "Balance between relevance (1.0) and diversity (0.0)"
                        },
                        "fetch_k": {
                            "type": "integer",
                            "description": "Number of candidates to consider before MMR reranking"
                        }
                    },
                    "description": "MMR diversity reranking options. Requires hybrid search (embedding provider must be configured)."
                },
                "per_layer_fusion": {
                    "type": "object",
                    "description": "Stage-1 fusion method override. Either {\"type\": \"Rrf\", \"k\": 60} or {\"type\": \"Weighted\", \"text_weight\": 0.5, \"vector_weight\": 0.5}."
                },
                "min_score": {
                    "type": "number",
                    "description": "Minimum score threshold. Results below this score are excluded."
                }
            },
            "required": ["query"]
        }
    })
}

fn memory_related_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_related",
        "description": "Pivot from a hit or named entity to facts connected through shared entities. Call after a search using a returned hit's canonical_id (default), or pass an entity name. Returns ranked, RankedHit-shaped results so pivots can chain.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "anchor": {
                    "type": "string",
                    "description": "The pivot: a fact's canonical_id (the value on a returned hit) or an entity name, per anchor_kind."
                },
                "anchor_kind": {
                    "type": "string",
                    "enum": ["canonical_id", "entity_name"],
                    "description": "How to interpret `anchor`. Defaults to canonical_id.",
                    "default": "canonical_id"
                },
                "entity_type": {
                    "type": "string",
                    "description": "Disambiguates an entity_name anchor and narrows the bridge entities walked through."
                },
                "relation_type": {
                    "type": "string",
                    "description": "Filters the one relation hop to edges of this relation_type."
                },
                "k": {
                    "type": "integer",
                    "description": "Maximum number of related facts to return",
                    "default": 10
                }
            },
            "required": ["anchor"]
        }
    })
}

fn memory_add_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_add",
        "description": "Store a new memory. With infer: true, uses LLM extraction to break content into structured facts before storing. Without infer, content is stored as-is.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Text content to store as a memory"
                },
                "memory_type": {
                    "type": "string",
                    "enum": ["semantic", "procedural", "episodic"],
                    "description": "Classification of the memory content"
                },
                "infer": {
                    "type": "boolean",
                    "description": "When true, uses LLM to extract structured facts from content before storing. Each fact becomes a separate memory."
                }
            },
            "required": ["content"]
        }
    })
}

fn memory_extract_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_extract",
        "description": "Retrieve a single memory by its ID. Returns the full content and metadata.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to retrieve"
                }
            },
            "required": ["memory_id"]
        }
    })
}

fn memory_update_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_update",
        "description": "Update an existing memory's content. The memory is replaced in the layer that owns it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to update"
                },
                "content": {
                    "type": "string",
                    "description": "New text content for the memory"
                },
                "memory_type": {
                    "type": "string",
                    "enum": ["semantic", "procedural", "episodic"],
                    "description": "Classification of the memory content"
                }
            },
            "required": ["memory_id", "content"]
        }
    })
}

fn memory_delete_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_delete",
        "description": "Delete a single memory by its ID.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to delete"
                }
            },
            "required": ["memory_id"]
        }
    })
}

fn memory_delete_all_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_delete_all",
        "description": "Delete all memories. Scoped to your personal layer by default.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "layer": {
                    "type": "string",
                    "description": "Optional layer ID override. Defaults to user's writable layer."
                }
            }
        }
    })
}

fn memory_list_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_list",
        "description": "List all stored memories. Returns memories across active layers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "layer": {
                    "type": "string",
                    "description": "Optional layer ID to restrict listing to a single layer."
                }
            }
        }
    })
}

fn memory_add_batch_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_add_batch",
        "description": "Store multiple memories at once. Each item is stored in the user's writable layer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "content": {
                                "type": "string",
                                "description": "Text content to store as a memory"
                            },
                            "memory_type": {
                                "type": "string",
                                "enum": ["semantic", "procedural", "episodic"],
                                "description": "Classification of the memory content"
                            }
                        },
                        "required": ["content"]
                    },
                    "description": "Array of memories to store"
                }
            },
            "required": ["items"]
        }
    })
}

fn memory_history_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_history",
        "description": "Show the change history for a memory. Returns timeline entries showing creates, updates, and deletes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to get history for"
                }
            },
            "required": ["memory_id"]
        }
    })
}

fn memory_stats_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_stats",
        "description": "Get memory system statistics. Returns total count and per-layer breakdown.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    })
}

fn memory_summarize_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_summarize",
        "description": "Consolidate memories within a single layer using LLM extraction. Reads all memories in the layer, extracts key facts, replaces originals with summarized versions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "layer_id": {
                    "type": "string",
                    "description": "Target layer to summarize. Defaults to the session's writable layer."
                }
            }
        }
    })
}

fn elastane_internalize_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "elastane_internalize",
        "description": "Create a personal derived copy of a shared memory in your writable layer. The source memory remains unchanged; the copy carries provenance linking it to the original.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to internalize"
                },
                "source_layer_id": {
                    "type": "string",
                    "description": "The layer ID that owns the source memory"
                },
                "text_override": {
                    "type": "string",
                    "description": "Optional replacement text for the internalized copy"
                }
            },
            "required": ["memory_id", "source_layer_id"]
        }
    })
}

fn elastane_list_tiers_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "elastane_list_tiers",
        "description": "List the database's tier hierarchy. Returns tiers ordered by authority (highest first) with layer counts and consensus thresholds.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    })
}

fn elastane_list_layers_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "elastane_list_layers",
        "description": "List active layers for the current session with their tier, priority, and read/write status.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    })
}

// ---------------------------------------------------------------------------
// MCP tool dispatch
// ---------------------------------------------------------------------------

fn format_hit(hit: &RankedHitDto) -> String {
    let name = hit
        .properties
        .get("name")
        .or_else(|| hit.properties.get("body"))
        .and_then(|v| v.as_str())
        .unwrap_or("<unnamed>");

    let canonical_id = hit.canonical_id.as_deref().unwrap_or("?");
    format!(
        "[{canonical_id}] (score: {:.3}, layer: {}, priority: {}) {name}",
        hit.score,
        hit.source_layer.as_str(),
        hit.source_priority
    )
}

async fn handle_memory_search(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let query = arguments
        .get("query")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `query`".to_string(),
        })?;

    let k = arguments.get("k").and_then(|v| v.as_u64()).unwrap_or(10) as usize;

    let tier_names: Option<Vec<String>> = arguments
        .get("tier_names")
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let diversity: Option<DiversityPolicyDto> = arguments
        .get("diversity")
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let per_layer_fusion: Option<PerLayerFusionDto> = arguments
        .get("per_layer_fusion")
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let min_score: Option<f64> = arguments.get("min_score").and_then(|v| v.as_f64());

    let search_request = MemorySearchRequest {
        label: "Memory".to_string(),
        text: Some(TextQueryDto {
            property: "body".to_string(),
            query_text: query.to_string(),
        }),
        vector: None,
        k,
        ranking: Default::default(),
        per_layer_fusion,
        include_derivations: false,
        diversity,
        expansion: None,
        tier_names,
        min_score,
        // Explain mode is an operator/CLI debugging surface (`memory search
        // --explain`), not exposed to agents through this MCP tool.
        explain: false,
        certified_only: false,
    };

    let response_bytes = post_json(transport, "/search", &search_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let search_response: MemorySearchResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse search response: {e}"),
    })?;

    let content: Vec<serde_json::Value> = search_response
        .hits
        .iter()
        .map(|hit| {
            serde_json::json!({
                "type": "text",
                "text": format_hit(hit)
            })
        })
        .collect();

    Ok(serde_json::json!({ "content": content }))
}

async fn handle_memory_related(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let anchor = arguments
        .get("anchor")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `anchor`".to_string(),
        })?;

    let anchor_kind = match arguments.get("anchor_kind").and_then(|v| v.as_str()) {
        None | Some("canonical_id") => AnchorKindDto::CanonicalId,
        Some("entity_name") => AnchorKindDto::EntityName,
        Some(other) => {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("invalid `anchor_kind`: {other:?} (expected canonical_id or entity_name)"),
            });
        }
    };

    let entity_type = arguments.get("entity_type").and_then(|v| v.as_str()).map(String::from);
    let relation_type = arguments
        .get("relation_type")
        .and_then(|v| v.as_str())
        .map(String::from);
    let k = arguments.get("k").and_then(|v| v.as_u64()).unwrap_or(10) as usize;

    let related_request = MemoryRelatedRequest {
        anchor: anchor.to_string(),
        anchor_kind,
        entity_type,
        relation_type,
        k,
    };

    let response_bytes = post_json(transport, "/memory/related", &related_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let related_response: MemoryRelatedResponse =
        serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
            code: -32603,
            message: format!("failed to parse related response: {e}"),
        })?;

    let content: Vec<serde_json::Value> = related_response
        .hits
        .iter()
        .map(|hit| {
            serde_json::json!({
                "type": "text",
                "text": format_hit(hit)
            })
        })
        .collect();

    Ok(serde_json::json!({ "content": content }))
}

async fn handle_memory_add(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let content = arguments
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `content`".to_string(),
        })?;

    let memory_type = arguments.get("memory_type").and_then(|v| v.as_str()).map(String::from);

    let infer = arguments.get("infer").and_then(|v| v.as_bool());

    let add_request = MemoryAddRequest {
        content: content.to_string(),
        layer_id: None,
        actor: "agent".to_string(),
        memory_type,
        metadata: None,
        infer,
        decree_strength: None,
    };

    let response_bytes = post_json(transport, "/memory/add", &add_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let add_response: MemoryAddResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse add response: {e}"),
    })?;

    let msg = if let Some(ref facts) = add_response.extracted_facts {
        format!(
            "Extracted {} fact(s) from content and stored as memory {} in layer {}:\n{}",
            facts.len(),
            add_response.canonical_id,
            add_response.layer_id.as_str(),
            facts.iter().map(|f| format!("- {f}")).collect::<Vec<_>>().join("\n"),
        )
    } else {
        format!(
            "Stored memory {} in layer {}",
            add_response.canonical_id,
            add_response.layer_id.as_str()
        )
    };

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": msg
        }]
    }))
}

async fn handle_memory_extract(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let memory_id = arguments
        .get("memory_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `memory_id`".to_string(),
        })?;

    let extract_request = MemoryExtractRequest {
        canonical_id: memory_id.to_string(),
    };

    let response_bytes = post_json(transport, "/memory/extract", &extract_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let extract_response: MemoryExtractResponse =
        serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
            code: -32603,
            message: format!("failed to parse extract response: {e}"),
        })?;

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": format!(
                "[{}] (layer: {}) {}",
                extract_response.canonical_id,
                extract_response.source_layer.as_str(),
                extract_response.content,
            )
        }]
    }))
}

async fn handle_memory_update(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let memory_id = arguments
        .get("memory_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `memory_id`".to_string(),
        })?;

    let content = arguments
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `content`".to_string(),
        })?;

    let memory_type = arguments.get("memory_type").and_then(|v| v.as_str()).map(String::from);

    let update_request = MemoryUpdateRequest {
        canonical_id: memory_id.to_string(),
        content: content.to_string(),
        actor: "agent".to_string(),
        memory_type,
        metadata: None,
        decree_strength: None,
    };

    let response_bytes = post_json(transport, "/memory/update", &update_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryUpdateResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse update response: {e}"),
    })?;

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": format!("Updated memory {} in layer {}", response.canonical_id, response.layer_id.as_str())
        }]
    }))
}

async fn handle_memory_delete(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let memory_id = arguments
        .get("memory_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `memory_id`".to_string(),
        })?;

    let delete_request = MemoryDeleteRequest {
        canonical_id: memory_id.to_string(),
        actor: "agent".to_string(),
    };

    let response_bytes = post_json(transport, "/memory/delete", &delete_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryDeleteResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse delete response: {e}"),
    })?;

    let text = if response.deleted {
        format!("Deleted memory {memory_id}")
    } else {
        format!("Memory {memory_id} not found")
    };

    Ok(serde_json::json!({ "content": [{ "type": "text", "text": text }] }))
}

async fn handle_memory_delete_all(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let layer = arguments.get("layer").and_then(|v| v.as_str());

    let delete_all_request = MemoryDeleteAllRequest {
        actor: "agent".to_string(),
        layer_id: layer.map(|s| elastane_core::LayerId::new(s).unwrap()),
    };

    let response_bytes = post_json(transport, "/memory/delete-all", &delete_all_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryDeleteAllResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse delete-all response: {e}"),
    })?;

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": format!("Deleted {} memories", response.deleted_count)
        }]
    }))
}

async fn handle_memory_list(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let layer = arguments.get("layer").and_then(|v| v.as_str());

    let list_request = MemoryListRequest {
        layer_id: layer.map(|s| elastane_core::LayerId::new(s).unwrap()),
        limit: None,
        after: None,
        after_layer: None,
    };

    let response_bytes = post_json(transport, "/memory/list", &list_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryListResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse list response: {e}"),
    })?;

    if response.memories.is_empty() {
        return Ok(serde_json::json!({
            "content": [{ "type": "text", "text": "No memories found" }]
        }));
    }

    let content: Vec<serde_json::Value> = response
        .memories
        .iter()
        .map(|m| {
            let mt = m.memory_type.as_deref().unwrap_or("unknown");
            serde_json::json!({
                "type": "text",
                "text": format!(
                    "[{}] (type: {}, layer: {}) {}",
                    m.canonical_id,
                    mt,
                    m.source_layer.as_str(),
                    m.content,
                )
            })
        })
        .collect();

    Ok(serde_json::json!({ "content": content }))
}

async fn handle_memory_add_batch(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let items_val = arguments.get("items").ok_or_else(|| JsonRpcError {
        code: -32602,
        message: "missing required parameter `items`".to_string(),
    })?;

    let items_arr = items_val.as_array().ok_or_else(|| JsonRpcError {
        code: -32602,
        message: "`items` must be an array".to_string(),
    })?;

    let items: Vec<MemoryAddRequest> = items_arr
        .iter()
        .map(|item| {
            let content = item.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let memory_type = item.get("memory_type").and_then(|v| v.as_str()).map(String::from);
            MemoryAddRequest {
                content,
                layer_id: None,
                actor: "agent".to_string(),
                memory_type,
                metadata: None,
                infer: None,
                decree_strength: None,
            }
        })
        .collect();

    let batch_request = MemoryAddBatchRequest {
        items,
        ingestion_run: None,
        dry_run: false,
    };

    let response_bytes = post_json(transport, "/memory/add-batch", &batch_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryAddBatchResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse add-batch response: {e}"),
    })?;

    let text = format!("Stored {} memories", response.results.len());
    let details: Vec<String> = response
        .results
        .iter()
        .map(|r| format!("  {} in layer {}", r.canonical_id, r.layer_id.as_str()))
        .collect();

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": format!("{}\n{}", text, details.join("\n"))
        }]
    }))
}

async fn handle_memory_history(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let memory_id = arguments
        .get("memory_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `memory_id`".to_string(),
        })?;

    let history_request = MemoryHistoryRequest {
        canonical_id: memory_id.to_string(),
    };

    let response_bytes = post_json(transport, "/memory/history", &history_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryHistoryResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse history response: {e}"),
    })?;

    if response.entries.is_empty() {
        return Ok(serde_json::json!({
            "content": [{ "type": "text", "text": format!("No history found for {memory_id}") }]
        }));
    }

    let content: Vec<serde_json::Value> = response
        .entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "type": "text",
                "text": format!(
                    "[{}] {} by {} on layer {}",
                    entry.id,
                    entry.action,
                    entry.actor,
                    entry.layer.as_str(),
                )
            })
        })
        .collect();

    Ok(serde_json::json!({ "content": content }))
}

async fn handle_memory_stats(
    transport: &Transport,
    session_id: Option<&str>,
    _arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let stats_request = MemoryStatsRequest {};

    let response_bytes = post_json(transport, "/memory/stats", &stats_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemoryStatsResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse stats response: {e}"),
    })?;

    let mut lines = vec![format!("Total memories: {}", response.total_memories)];
    for stat in &response.per_layer {
        lines.push(format!("  {}: {}", stat.layer_id.as_str(), stat.count));
    }

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": lines.join("\n")
        }]
    }))
}

async fn handle_memory_summarize(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let layer_id = arguments
        .get("layer_id")
        .and_then(|v| v.as_str())
        .map(|s| {
            elastane_core::LayerId::new(s).map_err(|e| JsonRpcError {
                code: -32602,
                message: format!("invalid layer_id: {e}"),
            })
        })
        .transpose()?;

    let summarize_request = MemorySummarizeRequest { layer_id };

    let response_bytes = post_json(transport, "/memory/summarize", &summarize_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: MemorySummarizeResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse summarize response: {e}"),
    })?;

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": format!(
                "Summarized {} memories into {} in layer {}",
                response.original_count,
                response.summarized_count,
                response.layer_id.as_str()
            )
        }]
    }))
}

async fn handle_elastane_internalize(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let memory_id = arguments
        .get("memory_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `memory_id`".to_string(),
        })?;

    let source_layer_id = arguments
        .get("source_layer_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `source_layer_id`".to_string(),
        })?;

    let text_override = arguments
        .get("text_override")
        .and_then(|v| v.as_str())
        .map(String::from);

    // Resolve target layer from session's writable layer via list-layers.
    let layers_request = ListLayersRequest {};
    let layers_bytes = post_json(transport, "/elastane/list-layers", &layers_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let layers_response: ListLayersResponse = serde_json::from_slice(&layers_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse list-layers response: {e}"),
    })?;

    let target_layer_id = layers_response
        .layers
        .iter()
        .find(|l| l.writable)
        .map(|l| l.layer_id.as_str().to_owned())
        .ok_or_else(|| JsonRpcError {
            code: -32603,
            message: "no writable layer in session".to_string(),
        })?;

    let internalize_request = InternalizeRequest {
        canonical_id: memory_id.to_string(),
        source_layer_id: elastane_core::LayerId::new(source_layer_id).map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("invalid source_layer_id: {e}"),
        })?,
        target_layer_id: elastane_core::LayerId::new(&target_layer_id).map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("invalid target_layer_id: {e}"),
        })?,
        actor: "agent".to_string(),
        text_override,
    };

    let response_bytes = post_json(transport, "/internalize", &internalize_request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: InternalizeResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse internalize response: {e}"),
    })?;

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": format!(
                "Internalized {} into layer {} (edges: {}, dropped: {})",
                response.canonical_id,
                target_layer_id,
                response.edges_imported,
                response.dropped_edges.len(),
            )
        }]
    }))
}

async fn handle_elastane_list_tiers(
    transport: &Transport,
    session_id: Option<&str>,
    _arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = ListTiersRequest {};
    let response_bytes = post_json(transport, "/elastane/list-tiers", &request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: ListTiersResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse list-tiers response: {e}"),
    })?;

    if response.tiers.is_empty() {
        return Ok(serde_json::json!({
            "content": [{ "type": "text", "text": "No tiers configured" }]
        }));
    }

    let mut lines = vec!["Tier hierarchy (highest authority first):".to_string()];
    for tier in &response.tiers {
        lines.push(format!(
            "  {} (priority: {}, layers: {}, consensus: {})",
            tier.name, tier.priority, tier.layer_count, tier.consensus_threshold,
        ));
    }

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": lines.join("\n") }]
    }))
}

async fn handle_elastane_list_layers(
    transport: &Transport,
    session_id: Option<&str>,
    _arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = ListLayersRequest {};
    let response_bytes = post_json(transport, "/elastane/list-layers", &request, session_id)
        .await
        .map_err(|msg| JsonRpcError {
            code: -32603,
            message: msg,
        })?;

    let response: ListLayersResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
        code: -32603,
        message: format!("failed to parse list-layers response: {e}"),
    })?;

    if response.layers.is_empty() {
        return Ok(serde_json::json!({
            "content": [{ "type": "text", "text": "No active layers" }]
        }));
    }

    let content: Vec<serde_json::Value> = response
        .layers
        .iter()
        .map(|l| {
            let rw = if l.writable { "read-write" } else { "read-only" };
            let selectors: Vec<String> = l.selectors.iter().map(|(k, v)| format!("{k}={v}")).collect();
            let sel_str = if selectors.is_empty() {
                String::new()
            } else {
                format!(" [{}]", selectors.join(", "))
            };
            serde_json::json!({
                "type": "text",
                "text": format!(
                    "{} ({}, tier: {}, priority: {}, {}){}",
                    l.layer_id.as_str(),
                    l.name,
                    l.tier,
                    l.priority,
                    rw,
                    sel_str,
                )
            })
        })
        .collect();

    Ok(serde_json::json!({ "content": content }))
}

async fn handle_tools_call(
    transport: &Transport,
    session_id: Option<&str>,
    params: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let tool_name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing `name` in tools/call params".to_string(),
        })?;

    let empty = serde_json::Value::Object(Default::default());
    let arguments = params.get("arguments").unwrap_or(&empty);

    match tool_name {
        "memory_search" => handle_memory_search(transport, session_id, arguments).await,
        "memory_related" => handle_memory_related(transport, session_id, arguments).await,
        "memory_add" => handle_memory_add(transport, session_id, arguments).await,
        "memory_extract" => handle_memory_extract(transport, session_id, arguments).await,
        "memory_update" => handle_memory_update(transport, session_id, arguments).await,
        "memory_delete" => handle_memory_delete(transport, session_id, arguments).await,
        "memory_delete_all" => handle_memory_delete_all(transport, session_id, arguments).await,
        "memory_list" => handle_memory_list(transport, session_id, arguments).await,
        "memory_add_batch" => handle_memory_add_batch(transport, session_id, arguments).await,
        "memory_history" => handle_memory_history(transport, session_id, arguments).await,
        "memory_stats" => handle_memory_stats(transport, session_id, arguments).await,
        "memory_summarize" => handle_memory_summarize(transport, session_id, arguments).await,
        "elastane_internalize" => handle_elastane_internalize(transport, session_id, arguments).await,
        "elastane_list_tiers" => handle_elastane_list_tiers(transport, session_id, arguments).await,
        "elastane_list_layers" => handle_elastane_list_layers(transport, session_id, arguments).await,
        _ => Err(JsonRpcError {
            code: -32602,
            message: format!("unknown tool: `{tool_name}`"),
        }),
    }
}

// ---------------------------------------------------------------------------
// MCP resource handlers
// ---------------------------------------------------------------------------

async fn handle_resources_read(
    transport: &Transport,
    session_id: Option<&str>,
    params: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let uri = params.get("uri").and_then(|v| v.as_str()).ok_or_else(|| JsonRpcError {
        code: -32602,
        message: "missing required parameter `uri`".to_string(),
    })?;

    match uri {
        "memory://config" => {
            let request = MemoryConfigRequest {};
            let response_bytes = post_json(transport, "/memory/config", &request, session_id)
                .await
                .map_err(|msg| JsonRpcError {
                    code: -32603,
                    message: msg,
                })?;
            let config: MemoryConfigResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
                code: -32603,
                message: format!("failed to parse config response: {e}"),
            })?;

            let mut text = String::new();
            if let Some(ref path) = config.db_path {
                text.push_str(&format!("Database path: {path}\n"));
            }
            text.push_str(&format!(
                "Embedding model: {}\n",
                config.embedding_model.as_deref().unwrap_or("not configured")
            ));
            text.push_str(&format!(
                "Extraction model: {}\n",
                config.extraction_model.as_deref().unwrap_or("not configured")
            ));
            let layer_strs: Vec<&str> = config.active_layers.iter().map(|l| l.as_str()).collect();
            text.push_str(&format!("Active layers: {}\n", layer_strs.join(", ")));
            if let Some(ref w) = config.writable_layer {
                text.push_str(&format!("Writable layer: {}\n", w.as_str()));
            }
            if let Some(ref u) = config.user {
                text.push_str(&format!("User: {u}\n"));
            }

            Ok(serde_json::json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "text/plain",
                    "text": text
                }]
            }))
        }
        "memory://stats" => {
            let request = MemoryStatsRequest {};
            let response_bytes = post_json(transport, "/memory/stats", &request, session_id)
                .await
                .map_err(|msg| JsonRpcError {
                    code: -32603,
                    message: msg,
                })?;
            let stats: MemoryStatsResponse = serde_json::from_slice(&response_bytes).map_err(|e| JsonRpcError {
                code: -32603,
                message: format!("failed to parse stats response: {e}"),
            })?;

            let mut text = format!("Total memories: {}\n\nPer layer:\n", stats.total_memories);
            for layer in &stats.per_layer {
                text.push_str(&format!("  {}: {}\n", layer.layer_id.as_str(), layer.count));
            }

            Ok(serde_json::json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "text/plain",
                    "text": text
                }]
            }))
        }
        _ => Err(JsonRpcError {
            code: -32602,
            message: format!("unknown resource: `{uri}`"),
        }),
    }
}

// ---------------------------------------------------------------------------
// MCP prompt handlers
// ---------------------------------------------------------------------------

const MANAGE_MEMORIES_PROMPT: &str = "\
You have access to a memory system that stores knowledge across layers. \
Use the following tools to manage memories:\n\n\
1. **Search**: Use `memory_search` to find relevant memories by query text.\n\
2. **List**: Use `memory_list` to see all stored memories.\n\
3. **Add**: Use `memory_add` to store new memories. Set `infer: true` to extract structured facts.\n\
4. **Update**: Use `memory_update` to modify an existing memory by its ID.\n\
5. **Delete**: Use `memory_delete` to remove a single memory, or `memory_delete_all` to clear all.\n\
6. **Stats**: Use `memory_stats` to see memory counts per layer.\n\
7. **History**: Use `memory_history` to view the change log for a specific memory.\n\n\
Start by searching or listing to understand what's already stored, then add, update, or delete as needed.";

const KNOWLEDGE_CAPTURE_PROMPT: &str = "\
You are helping capture knowledge from text into structured memories. Follow this workflow:\n\n\
1. **Identify** key facts, procedures, decisions, and relationships in the provided text.\n\
2. **Classify** each piece as semantic (factual knowledge), procedural (how-to), or episodic (event-based).\n\
3. **Store** each fact using `memory_add` with `infer: true` for automatic extraction, \
or `infer: false` with a clear, concise summary for manual storage.\n\
4. **Verify** storage by searching for the newly added memories with `memory_search`.\n\n\
Tips:\n\
- Break large documents into focused chunks before storing.\n\
- Use `memory_add_batch` for multiple related facts.\n\
- Prefer `infer: true` for unstructured text — the LLM will extract individual facts.\n\
- Use `memory_summarize` to consolidate old memories when they become redundant.";

fn handle_prompts_get(params: &serde_json::Value) -> Result<serde_json::Value, JsonRpcError> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `name`".to_string(),
        })?;

    let text = match name {
        "manage_memories" => MANAGE_MEMORIES_PROMPT,
        "knowledge_capture" => KNOWLEDGE_CAPTURE_PROMPT,
        _ => {
            return Err(JsonRpcError {
                code: -32602,
                message: format!("unknown prompt: `{name}`"),
            });
        }
    };

    Ok(serde_json::json!({
        "messages": [{
            "role": "user",
            "content": {
                "type": "text",
                "text": text
            }
        }]
    }))
}

// ---------------------------------------------------------------------------
// MCP method dispatch
// ---------------------------------------------------------------------------

async fn dispatch(transport: &Transport, session_id: Option<&str>, request: &JsonRpcRequest) -> JsonRpcResponse {
    let id = request.id.clone().unwrap_or(serde_json::Value::Null);

    match request.method.as_str() {
        "initialize" => JsonRpcResponse::success(
            id,
            serde_json::json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {},
                    "resources": {},
                    "prompts": {}
                },
                "serverInfo": {
                    "name": "elastane",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),

        "ping" => JsonRpcResponse::success(id, serde_json::json!({})),

        "tools/list" => JsonRpcResponse::success(
            id,
            serde_json::json!({
                "tools": [
                    memory_search_tool_definition(),
                    memory_related_tool_definition(),
                    memory_add_tool_definition(),
                    memory_add_batch_tool_definition(),
                    memory_extract_tool_definition(),
                    memory_update_tool_definition(),
                    memory_delete_tool_definition(),
                    memory_delete_all_tool_definition(),
                    memory_list_tool_definition(),
                    memory_history_tool_definition(),
                    memory_stats_tool_definition(),
                    memory_summarize_tool_definition(),
                    elastane_internalize_tool_definition(),
                    elastane_list_tiers_tool_definition(),
                    elastane_list_layers_tool_definition(),
                ]
            }),
        ),

        "tools/call" => match handle_tools_call(transport, session_id, &request.params).await {
            Ok(result) => JsonRpcResponse::success(id, result),
            Err(err) => JsonRpcResponse::error(id, err.code, err.message),
        },

        "resources/list" => JsonRpcResponse::success(
            id,
            serde_json::json!({
                "resources": [
                    {
                        "uri": "memory://config",
                        "name": "Memory Configuration",
                        "description": "Current configuration: database path, models, active layers, user",
                        "mimeType": "text/plain"
                    },
                    {
                        "uri": "memory://stats",
                        "name": "Memory Statistics",
                        "description": "Node counts per layer and total",
                        "mimeType": "text/plain"
                    }
                ]
            }),
        ),

        "resources/read" => match handle_resources_read(transport, session_id, &request.params).await {
            Ok(result) => JsonRpcResponse::success(id, result),
            Err(err) => JsonRpcResponse::error(id, err.code, err.message),
        },

        "prompts/list" => JsonRpcResponse::success(
            id,
            serde_json::json!({
                "prompts": [
                    {
                        "name": "manage_memories",
                        "description": "Guide through memory management: listing, searching, updating, and deleting memories"
                    },
                    {
                        "name": "knowledge_capture",
                        "description": "Guide through extracting knowledge from text into structured memories"
                    }
                ]
            }),
        ),

        "prompts/get" => match handle_prompts_get(&request.params) {
            Ok(result) => JsonRpcResponse::success(id, result),
            Err(err) => JsonRpcResponse::error(id, err.code, err.message),
        },

        _ => JsonRpcResponse::error(id, -32601, format!("method not found: `{}`", request.method)),
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub(crate) async fn run_connect(project_config_path: Option<&Path>) -> CliResult<()> {
    let (transport, session_id) = connect_transport(project_config_path).await?;

    let stdin = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut lines = stdin.lines();

    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }

        let request: JsonRpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = JsonRpcResponse::error(serde_json::Value::Null, -32700, format!("parse error: {e}"));
                let out = serde_json::to_string(&err_resp).expect("serialize error response");
                let _ = stdout.write_all(out.as_bytes()).await;
                let _ = stdout.write_all(b"\n").await;
                let _ = stdout.flush().await;
                continue;
            }
        };

        // Notifications have no id — don't send a response.
        if request.id.is_none() {
            continue;
        }

        let response = dispatch(&transport, session_id.as_deref(), &request).await;
        let out = serde_json::to_string(&response).expect("serialize response");
        stdout.write_all(out.as_bytes()).await.map_err(|e| CliError::Server {
            reason: format!("write to stdout: {e}"),
        })?;
        stdout.write_all(b"\n").await.map_err(|e| CliError::Server {
            reason: format!("write newline to stdout: {e}"),
        })?;
        stdout.flush().await.map_err(|e| CliError::Server {
            reason: format!("flush stdout: {e}"),
        })?;
    }

    // Clean up the session when the MCP client disconnects.
    if let Some(sid) = &session_id {
        let destroy_request = SessionDestroyRequest {
            session_id: sid.clone(),
        };
        let _ = post_json(&transport, "/session/destroy", &destroy_request, None).await;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_transport() -> Transport {
        Transport::Unix {
            client: build_unix_client(Path::new("/nonexistent")),
        }
    }

    #[test]
    fn dispatch_initialize_returns_capabilities() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let transport = make_test_transport();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(1)),
            method: "initialize".to_string(),
            params: serde_json::json!({}),
        };

        let response = rt.block_on(dispatch(&transport, None, &request));
        let result = response.result.unwrap();
        assert_eq!(result["protocolVersion"], "2024-11-05");
        assert!(result["capabilities"]["tools"].is_object());
        assert_eq!(result["serverInfo"]["name"], "elastane");
    }

    #[test]
    fn dispatch_tools_list_returns_memory_search() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let transport = make_test_transport();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(2)),
            method: "tools/list".to_string(),
            params: serde_json::json!({}),
        };

        let response = rt.block_on(dispatch(&transport, None, &request));
        let result = response.result.unwrap();
        let tools = result["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 15);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"memory_search"));
        assert!(names.contains(&"memory_related"));
        assert!(names.contains(&"memory_add"));
        assert!(names.contains(&"memory_add_batch"));
        assert!(names.contains(&"memory_extract"));
        assert!(names.contains(&"memory_update"));
        assert!(names.contains(&"memory_delete"));
        assert!(names.contains(&"memory_delete_all"));
        assert!(names.contains(&"memory_list"));
        assert!(names.contains(&"memory_history"));
        assert!(names.contains(&"memory_stats"));
        assert!(names.contains(&"elastane_internalize"));
        assert!(names.contains(&"elastane_list_tiers"));
        assert!(names.contains(&"elastane_list_layers"));
    }

    #[test]
    fn dispatch_ping_returns_empty_result() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let transport = make_test_transport();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(3)),
            method: "ping".to_string(),
            params: serde_json::json!({}),
        };

        let response = rt.block_on(dispatch(&transport, None, &request));
        let result = response.result.unwrap();
        assert_eq!(result, serde_json::json!({}));
    }

    #[test]
    fn dispatch_unknown_method_returns_error() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let transport = make_test_transport();
        let request = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(serde_json::json!(4)),
            method: "nonexistent/method".to_string(),
            params: serde_json::json!({}),
        };

        let response = rt.block_on(dispatch(&transport, None, &request));
        assert!(response.error.is_some());
        assert_eq!(response.error.unwrap().code, -32601);
    }

    #[test]
    fn format_hit_includes_provenance() {
        let hit = RankedHitDto {
            canonical_id: Some("mem-1".to_string()),
            node_id: 42,
            score: 0.95,
            label: "Memory".to_string(),
            properties: {
                let mut m = std::collections::HashMap::new();
                m.insert("body".to_string(), serde_json::json!("the quick brown fox"));
                m
            },
            source_layer: elastane_core::LayerId::new("alice").unwrap(),
            source_priority: 1,
            explain: None,
            certification: None,
        };

        let formatted = format_hit(&hit);
        assert!(formatted.contains("mem-1"));
        assert!(formatted.contains("0.950"));
        assert!(formatted.contains("alice"));
        assert!(formatted.contains("the quick brown fox"));
    }
}
