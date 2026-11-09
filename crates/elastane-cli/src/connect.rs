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
    MemorySummarizeResponse, MemoryUpdateRequest, MemoryUpdateResponse, PageBacklinkEntryDto, PageBacklinksRequest,
    PageBacklinksResponse, PageCitationDto, PageDeleteRequest, PageDeleteResponse, PageGetRequest, PageGetResponse,
    PageHolderDto, PageListRequest, PageListResponse, PagePublishRequest, PagePublishResponse, PagePutRequest,
    PagePutResponse, PageRenameRequest, PageRenameResponse, PageRestoreRequest, PageRestoreResponse, PageSectionDto,
    PerLayerFusionDto, RankedHitDto, SessionDestroyRequest, TextQueryDto, WRITE_REVISION,
};

#[cfg(test)]
use crate::transport::build_unix_client;
use crate::transport::{BACKLINKS_UNSUPPORTED, Transport, connect_transport, post_json, post_json_status};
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
                },
                "filter": {
                    "type": "object",
                    "description": FILTER_DESCRIPTION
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

/// The `filter` property description shared by `memory_search` and `memory_list`.
const FILTER_DESCRIPTION: &str = "Optional property filter. Keys are fully qualified, as a read returns them: `meta.priority` for a key you set through metadata, `frontmatter.author` for document frontmatter. Do not drop the `meta.` prefix here. A value is a string, number or boolean (equality), or a list of them (matches any). Every key must match. A number matches a stored number of the same kind, so `5` matches a stored 5 and not 5.0. Maps, null and empty lists are refused. Retired memories never match.";

/// The `metadata` property description shared by `memory_add` and the batch item schema.
const METADATA_DESCRIPTION: &str = "Optional typed metadata. Keys match [a-z0-9][a-z0-9_-]* (no dots, at most 128 bytes) and are stored as `meta.<key>`. Do not add the `meta.` prefix yourself. Values may be strings, numbers, booleans, lists or objects. CLI keys stay bare, so a note written from the CLI and one written here keep their keys in different namespaces.";

fn memory_add_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_add",
        "description": "Store a new memory. With infer: true, uses LLM extraction to break content into structured facts before storing. Without infer, content is stored as-is under a generated ID, or under `canonical_id` when you give one. A `canonical_id` that is already taken is refused: use memory_update to change that memory, or memory_add_batch to replace it. Prefer namespaced IDs such as `notes:project-x:decision-1`. IDs starting with `ingest:`, `fact:`, `entity:`, `ref:`, `wiki:page:` or `page:` are reserved. A client-chosen ID can match the same ID in another layer, and then consensus can fire across layers where a tier opts in to automatic materialization.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Text content to store as a memory"
                },
                "canonical_id": {
                    "type": "string",
                    "description": "Optional stable name for the memory, at most 256 bytes, with no leading or trailing whitespace or control characters. Not combinable with infer."
                },
                "memory_type": {
                    "type": "string",
                    "enum": ["semantic", "procedural", "episodic"],
                    "description": "Classification of the memory content"
                },
                "infer": {
                    "type": "boolean",
                    "description": "When true, uses LLM to extract structured facts from content before storing. Each fact becomes a separate memory. Not combinable with canonical_id or metadata."
                },
                "metadata": {
                    "type": "object",
                    "description": METADATA_DESCRIPTION
                }
            },
            "required": ["content"]
        }
    })
}

fn memory_extract_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_extract",
        "description": "Retrieve a single memory by its ID. Returns the full content, the layer it was read from, and its `meta.*` metadata keys. When the ID lives in several layers, it reads the most authoritative copy and lists the layers that hold it.",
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
        "description": "Update an existing memory. Update merges: it changes only what you pass. Content is optional. Without it, the stored content and its embedding stay as they are. Metadata keys you pass are set, other keys are kept, and `remove_metadata` drops keys. A request that changes nothing is refused. It writes your writable layer's copy when that layer holds the ID, else the only visible copy. When several other layers hold the ID, name one with `layer`. Metadata cannot be changed on IDs starting with `ingest:`, `fact:`, `entity:`, `ref:`, `wiki:page:` or `page:`. An ID starting with `ingest:`, `wiki:page:` or `page:` is refused outright, since a pipeline owns it: ingestion writes `ingest:` nodes and an operator retires them with `elastane retire`, and a wiki page is rewritten with page_put. To replace a memory and drop the keys you do not restate, use memory_add_batch with the same `canonical_id`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to update"
                },
                "content": {
                    "type": "string",
                    "description": "New text content for the memory. Omit it to keep the stored content."
                },
                "memory_type": {
                    "type": "string",
                    "enum": ["semantic", "procedural", "episodic"],
                    "description": "Classification of the memory content"
                },
                "metadata": {
                    "type": "object",
                    "description": "Keys to set or overwrite, with the same key rules as memory_add. A map value is replaced whole. Other stored keys are kept."
                },
                "remove_metadata": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Keys to remove, written as you pass them in metadata (without the `meta.` prefix). A key may not also appear in metadata."
                },
                "layer": {
                    "type": "string",
                    "description": "The layer whose copy to update. Needed only when the ID lives in several layers and none is your writable layer."
                }
            },
            "required": ["memory_id"]
        }
    })
}

fn memory_delete_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_delete",
        "description": "Delete a single memory by its ID. It deletes your writable layer's copy. If your writable layer does not hold the ID, the delete is refused and names the layers that do. Pass `layer` to delete a copy elsewhere. An ID starting with `ingest:`, `wiki:page:` or `page:` is refused, since a pipeline owns it: remove a wiki page with page_delete, and ask an operator to retire ingested content with `elastane retire`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "memory_id": {
                    "type": "string",
                    "description": "The canonical ID of the memory to delete"
                },
                "layer": {
                    "type": "string",
                    "description": "The layer whose copy to delete. Needed when your writable layer does not hold the ID."
                }
            },
            "required": ["memory_id"]
        }
    })
}

fn memory_delete_all_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_delete_all",
        "description": "Delete all memories. Scoped to your personal layer by default. Nodes under `ingest:`, `wiki:page:` and `page:` are left alone, and the reply counts them by prefix and names the path that removes them: page_delete for a wiki page, and an operator's `elastane retire` for ingested content.",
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
        "description": "List stored memories. Returns memories across active layers, or only those that match `filter`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "layer": {
                    "type": "string",
                    "description": "Optional layer ID to restrict listing to a single layer."
                },
                "filter": {
                    "type": "object",
                    "description": FILTER_DESCRIPTION
                }
            }
        }
    })
}

fn page_list_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_list",
        "description": "List pages, one line per page, sorted by page key: the page key, the title, and a one-line summary. Pages come from ingested documents and from agents that wrote them with page_put. The summary is the page's frontmatter `summary`, else its `description`, else its first prose paragraph, cut to 200 characters. This is the catalog of the corpus. Pass `namespace` to list one corpus: `wiki:page:` lists the agent-written pages. A page that your own writable layer holds can be a draft that a more authoritative layer's copy hides from a default read, so list it with `layer`. Pass the `next_after` value back as `after` for the next page. Use page_get to read a page, and to see the layers that hold it and its version.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "layer": {
                    "type": "string",
                    "description": "Optional layer ID. Lists the pages that layer holds, each read from that layer. Your own writable layer is the `Writable layer:` line of the `memory://config` resource."
                },
                "namespace": {
                    "type": "string",
                    "description": "Optional key prefix. It must end in `:` or `/`, so it matches whole segments. Examples: `wiki:page:`, `ingest:doc:@repo/github.com/org/web:`."
                },
                "after": {
                    "type": "string",
                    "description": "The `next_after` cursor from the previous page."
                },
                "limit": {
                    "type": "integer",
                    "description": "Rows per page. Defaults to 50. At most 200."
                }
            }
        }
    })
}

fn page_get_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_get",
        "description": "Read a whole page in section order. A page comes from one layer only: the most authoritative layer that holds it, or the layer named in `layer`. The reply names that layer, every layer that holds the page, and any decree section the chosen layer hides. Each section shows its anchor, heading path and text, and flags: order unknown, probably stale, unstripped, non-contiguous, heading path ambiguous. A section that cites other sections with `elastane:` links shows one `Citation` line each. A section that links to other pages with `.md` links or `[[wiki-links]]` shows one `Link` line each. A line says resolved, with the page and the layer that answers, ambiguous, with every page the link could name, retired, with the live successor when one is found, missing, or unchecked. A link also says how its target was found: exact, filename, slug or alias. Titles are never matched. Sections with no `cites` list are counted, since their links are unknown until a full re-ingest. A page over 1000 chunks or 1 MiB is refused, whoever wrote it. Read it one section at a time with `anchor`. A page that an agent wrote with page_put also shows its `Version` per layer and its frontmatter block. Pass the version of the copy you act on as `expected_version` to page_put, page_delete, page_rename or page_restore. page_publish takes the version of the copy it writes as `expected_version` and the version of the copy it reads from as `expected_source_version`. Your own copy is the least authoritative one, so once a more authoritative layer holds the same page, a read without `layer` returns that layer's copy and not your draft. Read your draft with `layer` set to the `Writable layer:` line of the `memory://config` resource. The holder list marks your writable layer.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "A page key such as `ingest:doc:wiki:123`, or the ID of one of its sections. A section ID reads that section."
                },
                "anchor": {
                    "type": "string",
                    "description": "Read only the section with this anchor."
                },
                "layer": {
                    "type": "string",
                    "description": "Read this layer's version of the page. Your own writable layer is the `Writable layer:` line of the `memory://config` resource."
                }
            },
            "required": ["target"]
        }
    })
}

fn page_backlinks_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_backlinks",
        "description": "List the pages that link to a page or to one of its sections, one entry per link, grouped by the citing page and sorted by page key. Use it to see what depends on a page before you change, rename or delete it. A link is an `elastane:` citation, a `.md` link, or a `[[wiki-link]]`. Each entry names the citing section, the kind of link, how the target was found (exact, filename, slug or alias), and the status: resolved, ambiguous with the target among the pages the link could name, retired when the link names a page or section that the target replaced, or missing. A target that no layer holds live still answers with the links that name its key, as retired or missing, so a deleted page shows who still links to it. A page is read from the version that page_get would read, so a draft that a more authoritative layer hides counts only when you pass `layer`. A page's links to itself are left out. Sections with no `cites` list are counted, since their links are unknown until a full re-ingest. Pass the `next_after` value back as `after` for the next page. The call reads every layer's links, so it costs more than page_list. Use page_get to read a citing page.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "A page key such as `ingest:doc:wiki:123`, or the ID of one of its sections. A section ID returns only the links that resolve to that section."
                },
                "layer": {
                    "type": "string",
                    "description": "Read the citing pages from this layer only. Your own writable layer is the `Writable layer:` line of the `memory://config` resource."
                },
                "after": {
                    "type": "string",
                    "description": "The `next_after` cursor from the previous page."
                },
                "limit": {
                    "type": "integer",
                    "description": "Citing pages per call. Defaults to 50. At most 200."
                }
            },
            "required": ["target"]
        }
    })
}

fn page_put_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_put",
        "description": "Write a whole markdown page into your own writable layer. The layer is created on your first write, and the tool takes no target layer. Pass the whole page every time: sections are replaced by heading, and a heading the new text drops is retired, not deleted. `expected_version` is required. It is the `Version` that page_get shows for your own layer's copy, or `absent` for a page your layer does not hold yet, so a first write uses `expected_version: \"absent\"`. A stale version is refused with the current one: read the page again and edit that text. To edit a page, read it with page_get, with `layer` set to the `Writable layer:` line of the `memory://config` resource when another layer holds the same page, change the text, keep its frontmatter block between `---` fences, and put it back. A put that changes nothing leaves the version alone. The reply gives the new version, the layer written, the layer that a read of the page chooses now, and every layer that holds the page. Your layer is the least authoritative one, so when another layer holds the page, a read without `layer` returns that layer's copy and not yours. The memory tools do not change wiki pages. A page over 1000 chunks or 1 MiB, an empty page, a duplicate sibling heading and a secret the policy rejects are refused. A page near the 1 MiB limit can be too large for page_get to return whole: read it one section at a time with `anchor`.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {
                    "type": "string",
                    "description": "The page's name, already normalized: lowercase letters and digits joined by `-`, at most 256 bytes. The page key is `wiki:page:` and the slug."
                },
                "markdown": {
                    "type": "string",
                    "description": "The whole page: optional frontmatter between `---` fences, then headings and text. Links of the form `[text](elastane:wiki:page:other-slug:section-anchor)` cite a section."
                },
                "expected_version": {
                    "type": "string",
                    "description": "The `Version` of your own layer's copy, as page_get returned it, or `absent` for a first write."
                }
            },
            "required": ["slug", "markdown", "expected_version"]
        }
    })
}

fn page_delete_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_delete",
        "description": "Remove a page from your own writable layer, or from the layer named in `layer`. Every live section is retired, not erased. Without `layer` the tool acts on your own layer and never falls back to another layer's copy: a page that a shared layer holds stays there. To remove the shared copy, name that layer. Another layer needs a write grant on it or a `page_publish` grant, which an operator gives you with `elastane policy grant --capability page_publish`. `expected_version` is required: the `Version` that page_get shows for the copy in the layer you act on. A delete of a page that layer does not hold is refused, and the reply names the layers that hold it. A repeat of a delete that already landed reports it as already applied. The reply gives the layer a read of the page chooses now, and every layer that still holds it. To empty a page, use this tool: page_put refuses an empty page.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {
                    "type": "string",
                    "description": "The page's name, as in page_put."
                },
                "expected_version": {
                    "type": "string",
                    "description": "The `Version` of the copy in the layer you act on, as page_get returned it."
                },
                "layer": {
                    "type": "string",
                    "description": "The layer to remove the page from. Omit it for your own writable layer, the `Writable layer:` line of the `memory://config` resource."
                }
            },
            "required": ["slug", "expected_version"]
        }
    })
}

fn page_rename_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_rename",
        "description": "Rename a page in your own writable layer, or in the layer named in `layer`. Every live section moves to the same heading under the new slug, with its text unchanged, and the old sections are retired, not erased. Each new section is linked to the old section it replaces. Without `layer` the tool acts on your own layer and never renames another layer's copy: a shared layer that holds the old slug keeps it. To rename the shared copy, name that layer. Another layer needs a write grant on it or a `page_publish` grant, which an operator gives you with `elastane policy grant --capability page_publish`. `expected_version` is required: the `Version` that page_get shows for the OLD slug in the layer you act on. A stale version is refused with the current one. The rename is refused when that layer holds no live section of the old slug, when it already holds the new slug, and when either slug is not normalized. A repeat of a rename that already landed reports it as already applied. To change the text as well, rename first and then page_put the new slug with the version this tool returns. The reply gives the new slug's page key and version, the layer written, the layer that a read of the new slug chooses now, and every layer that holds the new slug.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "old_slug": {
                    "type": "string",
                    "description": "The page's current name, as in page_put."
                },
                "new_slug": {
                    "type": "string",
                    "description": "The page's new name, already normalized: lowercase letters and digits joined by `-`, at most 256 bytes."
                },
                "expected_version": {
                    "type": "string",
                    "description": "The `Version` of the old slug's copy in the layer you act on, as page_get returned it."
                },
                "layer": {
                    "type": "string",
                    "description": "The layer to rename the page in. Omit it for your own writable layer, the `Writable layer:` line of the `memory://config` resource."
                }
            },
            "required": ["old_slug", "new_slug", "expected_version"]
        }
    })
}

fn page_restore_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_restore",
        "description": "Write a past version of a page in your own writable layer, or in the layer named in `layer`, again. Use it to undo a bad edit or a delete. `to_version` is the `Version` of the version to bring back: a version that page_get or an earlier page_put, page_rename, page_publish or page_restore returned for that layer's copy. `expected_version` is the version that layer holds now, or `absent` after a page_delete. The past version is written as one new version, as a page_put of that text would be: sections it lacks are retired, nothing retired is revived, and the text, keys and vectors are the ones that version held. A `to_version` that layer never held is refused, and the refusal lists the latest versions it did hold. Without `layer` the tool acts on your own layer. Another layer needs a write grant on it or a `page_publish` grant, which an operator gives you with `elastane policy grant --capability page_publish`. A stale `expected_version` is refused with the current one. A repeat of a restore that already landed reports it as already applied. The reply gives the new version, the layer written, the layer that a read of the page chooses now, and every layer that holds the page. It cannot restore the page to `absent`: use page_delete for that.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {
                    "type": "string",
                    "description": "The page's name, as in page_put."
                },
                "to_version": {
                    "type": "string",
                    "description": "The `Version` of the past version to write again."
                },
                "expected_version": {
                    "type": "string",
                    "description": "The `Version` of the copy in the layer you act on now, or `absent` after a page_delete."
                },
                "layer": {
                    "type": "string",
                    "description": "The layer to restore the page in. Omit it for your own writable layer, the `Writable layer:` line of the `memory://config` resource."
                }
            },
            "required": ["slug", "to_version", "expected_version"]
        }
    })
}

fn page_publish_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "page_publish",
        "description": "Copy a page from one layer into another, as a unit. By default the copy comes from your own writable layer: use it to share a reviewed draft. Every section is written to `to_layer`, a section of the target that the source lacks is retired, not erased, and the source is not changed. `to_layer` must already exist: the tool never creates a layer, so a shared layer is created by an operator first. Your own writable layer is created on your first write. Two versions are required, and both are checked together: `expected_version` is the `Version` of the `to_layer` copy, or `absent` for a first publish, and `expected_source_version` is the `Version` of the layer you copy from. A stale version is refused with the current one: read the page again. A draft you changed after reading it is refused, so only the text you reviewed ships, and a draft cannot overwrite a newer version in the target. A repeat of a publish that already landed reports it as already applied. The copy records who published it, from which layer and when. Writing to a layer that is not your own needs a write grant on it, or a `page_publish` grant. A `page_publish` grant lets you publish into the layer and also rename, delete and restore pages in it, and nothing else: it allows no memory write. An operator must give you the grant with `elastane policy grant --capability page_publish <layer>`. To start editing from the latest shared version, publish from the shared layer into your own writable layer. A secret the current policy would redact is refused, since the text is copied unchanged: take it out of the source with page_put first. The reply gives the target's new version, the layer written, the layer that a read of the page chooses now, and every layer that holds the page.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug": {
                    "type": "string",
                    "description": "The page's name, as in page_put."
                },
                "to_layer": {
                    "type": "string",
                    "description": "The layer to publish into. Your own writable layer is the `Writable layer:` line of the `memory://config` resource."
                },
                "expected_version": {
                    "type": "string",
                    "description": "The `Version` of the `to_layer` copy, as page_get returned it with `layer` set to `to_layer`, or `absent` for a first publish."
                },
                "expected_source_version": {
                    "type": "string",
                    "description": "The `Version` of the layer you copy from, as page_get returned it."
                },
                "from_layer": {
                    "type": "string",
                    "description": "The layer to copy from. Omit it for your own writable layer. You must be able to see it."
                }
            },
            "required": ["slug", "to_layer", "expected_version", "expected_source_version"]
        }
    })
}

fn memory_add_batch_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_add_batch",
        "description": "Store multiple memories at once in the user's writable layer. Batch replaces: an item whose `canonical_id` already exists overwrites that memory and drops every metadata key it does not restate. Use memory_update to change only some keys. Items without a `canonical_id` get a generated ID. Prefer namespaced IDs such as `notes:project-x:decision-1`. IDs starting with `ingest:`, `fact:`, `entity:`, `ref:`, `wiki:page:` or `page:` are reserved. A client-chosen ID can match the same ID in another layer, and then consensus can fire across layers where a tier opts in to automatic materialization. A bad item refuses the whole batch.",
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
                            "canonical_id": {
                                "type": "string",
                                "description": "Optional stable name for the memory, at most 256 bytes."
                            },
                            "memory_type": {
                                "type": "string",
                                "enum": ["semantic", "procedural", "episodic"],
                                "description": "Classification of the memory content"
                            },
                            "metadata": {
                                "type": "object",
                                "description": METADATA_DESCRIPTION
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
        "description": "Get memory system statistics. Returns the total count and, per layer, the live and retired node counts, split by ID namespace (`ingest:doc:`, `wiki:page:`, `fact:`, `entity:` and so on, with `other` for IDs that have no reserved prefix). Also returns the size of the timeline database. A rewrite of a node retires its earlier copy and nothing purges it, so the retired counts show how much a layer has grown.",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    })
}

fn memory_summarize_tool_definition() -> serde_json::Value {
    serde_json::json!({
        "name": "memory_summarize",
        "description": "Consolidate memories within a single layer using LLM extraction. Reads all memories in the layer, extracts key facts, replaces originals with summarized versions. Nodes under `ingest:`, `wiki:page:` and `page:` are neither read nor replaced, and the reply counts them by prefix. Memories that carry a decree are left live and counted. The call is refused with a conflict when a memory changed while it ran, and then changes nothing.",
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
        "description": "Create a personal derived copy of a shared memory in your writable layer. The source memory remains unchanged; the copy carries provenance linking it to the original. A section of a page (an ID starting with `ingest:doc:`, `wiki:page:` or `page:`) is refused, since a page moves between layers as a whole.",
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
    let mut text = format!(
        "[{canonical_id}] (score: {:.3}, layer: {}, priority: {}) {name}",
        hit.score,
        hit.source_layer.as_str(),
        hit.source_priority
    );
    // The page key and anchor come from the ID by the one parse that the mint shares. A stored property could
    // name any page, so none is read.
    if let Some(parsed) = hit.canonical_id.as_deref().and_then(elastane_core::parse_section_id) {
        text.push_str(&format!(
            "\n  page: {}, section: {} (read the page with page_get)",
            parsed.page_key, parsed.anchor
        ));
        // The title goes last, on its own line, so its own punctuation cannot run into the hint.
        let title = hit.properties.get("title").map(plain_property);
        if let Some(title) = title.as_ref().and_then(|v| v.as_str()) {
            text.push_str(&format!("\n  title: {title}"));
        }
    }
    text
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
        filter: filter_argument(arguments)?,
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

// --------------------------------------------------------------------------- Argument helpers
// shared by the write tools
// ---------------------------------------------------------------------------

/// The longest agent metadata key, in bytes.
const MAX_AGENT_KEY_BYTES: usize = 128;

/// The storage prefix for agent metadata keys.
const AGENT_KEY_PREFIX: &str = "meta.";

fn invalid_params(message: String) -> JsonRpcError {
    JsonRpcError { code: -32602, message }
}

fn internal_error(message: String) -> JsonRpcError {
    JsonRpcError { code: -32603, message }
}

/// Maps an agent metadata key to the key the server stores it under.
///
/// A key matches `[a-z0-9][a-z0-9_-]*` and is at most 128 bytes. Any other key is refused, never
/// folded. A key that already starts with `meta.` gets an error that says to drop the prefix:
/// without it, an agent that reads `meta.priority` back and passes it to an update would write
/// `meta.meta.priority`.
fn agent_storage_key(key: &str) -> Result<String, JsonRpcError> {
    if key.starts_with(AGENT_KEY_PREFIX) {
        return Err(invalid_params(format!(
            "metadata key `{key}` starts with `meta.`: drop the prefix, the server adds it"
        )));
    }
    let mut chars = key.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !first_ok || !rest_ok {
        return Err(invalid_params(format!(
            "metadata key `{key}` is not allowed: use lowercase letters, digits, `_` and `-`, starting with a letter or digit, with no dots"
        )));
    }
    if key.len() > MAX_AGENT_KEY_BYTES {
        return Err(invalid_params(format!(
            "metadata key `{key}` is {} bytes, over the {MAX_AGENT_KEY_BYTES} byte cap",
            key.len()
        )));
    }
    Ok(format!("{AGENT_KEY_PREFIX}{key}"))
}

/// Reads an optional `filter` object argument.
///
/// Filter keys are fully qualified, so they pass through unmapped: an agent filters on
/// `meta.priority`, the key a read returns. The server checks the values.
fn filter_argument(
    arguments: &serde_json::Value,
) -> Result<Option<std::collections::HashMap<String, serde_json::Value>>, JsonRpcError> {
    match arguments.get("filter") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Object(map)) => Ok(Some(map.clone().into_iter().collect())),
        Some(_) => Err(invalid_params("`filter` must be an object of key to value".to_owned())),
    }
}

/// Reads an optional `metadata` object argument and maps its keys.
fn agent_metadata(
    value: Option<&serde_json::Value>,
) -> Result<Option<std::collections::HashMap<String, serde_json::Value>>, JsonRpcError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(object) = value.as_object() else {
        return Err(invalid_params("`metadata` must be an object".to_string()));
    };
    let mut mapped = std::collections::HashMap::with_capacity(object.len());
    for (key, v) in object {
        mapped.insert(agent_storage_key(key)?, v.clone());
    }
    Ok(Some(mapped))
}

/// Reads an optional `remove_metadata` array argument and maps its keys.
fn agent_remove_keys(value: Option<&serde_json::Value>) -> Result<Option<Vec<String>>, JsonRpcError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(items) = value.as_array() else {
        return Err(invalid_params("`remove_metadata` must be an array of keys".to_string()));
    };
    items
        .iter()
        .map(|item| {
            let key = item
                .as_str()
                .ok_or_else(|| invalid_params("`remove_metadata` must be an array of strings".to_string()))?;
            agent_storage_key(key)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// Reads an optional string argument. A value of another type is refused.
fn optional_string(arguments: &serde_json::Value, name: &str) -> Result<Option<String>, JsonRpcError> {
    match arguments.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(invalid_params(format!("`{name}` must be a string"))),
    }
}

/// Reads an optional `layer` argument as a layer ID. A bad ID is a loud error.
fn optional_layer(arguments: &serde_json::Value) -> Result<Option<elastane_core::LayerId>, JsonRpcError> {
    optional_string(arguments, "layer")?
        .map(|s| elastane_core::LayerId::new(&s).map_err(|e| invalid_params(format!("invalid `layer` `{s}`: {e}"))))
        .transpose()
}

/// Adds the tools that replace or update a memory to a server collision error.
///
/// The bridge matches the server's collision message text, not the 409 status, because a binding
/// decree also returns 409.
fn with_collision_hint(message: String) -> String {
    if message.contains(elastane_core::NODE_ALREADY_EXISTS_MESSAGE) {
        format!(
            "{message}. A memory with this `canonical_id` already exists. Use memory_update to change it, memory_add_batch with the same `canonical_id` to replace it, or choose another `canonical_id`"
        )
    } else {
        message
    }
}

fn layer_names(layers: &[elastane_core::LayerId]) -> String {
    layers.iter().map(|l| l.as_str()).collect::<Vec<_>>().join(", ")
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
    let canonical_id = optional_string(arguments, "canonical_id")?;
    let metadata = agent_metadata(arguments.get("metadata"))?;

    let add_request = MemoryAddRequest {
        content: content.to_string(),
        canonical_id,
        layer_id: None,
        actor: "agent".to_string(),
        memory_type,
        metadata,
        infer,
        decree_strength: None,
        write_revision: Some(WRITE_REVISION),
        coordinates: None,
    };

    let response_bytes = post_json(transport, "/memory/add", &add_request, session_id)
        .await
        .map_err(|msg| internal_error(with_collision_hint(msg)))?;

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
        layer_id: None,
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
            "text": format_extract(&extract_response)
        }]
    }))
}

/// Unwraps the type tag on a stored property value.
///
/// The server serializes a stored value as `{"String": "x"}`, `{"Int64": 3}`, `{"List": [...]}` and
/// so on. An agent wrote plain JSON, so it reads plain JSON back. A value in a shape this does not
/// know is returned as it is.
fn plain_property(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) if s == "Null" => serde_json::Value::Null,
        serde_json::Value::Object(object) if object.len() == 1 => {
            let (tag, inner) = object.iter().next().expect("one entry");
            match (tag.as_str(), inner) {
                ("String" | "Int64" | "Float64" | "Bool", inner) => inner.clone(),
                ("List", serde_json::Value::Array(items)) => {
                    serde_json::Value::Array(items.iter().map(plain_property).collect())
                }
                ("Map", serde_json::Value::Object(entries)) => {
                    serde_json::Value::Object(entries.iter().map(|(k, v)| (k.clone(), plain_property(v))).collect())
                }
                _ => value.clone(),
            }
        }
        other => other.clone(),
    }
}

/// Renders an extract response: the content, the agent's `meta.*` keys, and where else the ID
/// lives.
fn format_extract(response: &MemoryExtractResponse) -> String {
    let mut text = format!(
        "[{}] (layer: {}) {}",
        response.canonical_id,
        response.source_layer.as_str(),
        response.content,
    );
    let mut meta: Vec<(&String, &serde_json::Value)> = response
        .properties
        .iter()
        .filter(|(k, _)| k.starts_with(AGENT_KEY_PREFIX))
        .collect();
    meta.sort_by(|a, b| a.0.cmp(b.0));
    for (key, value) in meta {
        text.push_str(&format!("\n{key}: {}", plain_property(value)));
    }
    if response.holder_layers.len() > 1 {
        text.push_str(&format!(
            "\nThis ID is held by layers: {}",
            layer_names(&response.holder_layers)
        ));
    }
    if let Some(writable) = &response.writable_layer {
        text.push_str(&format!(
            "\nYour writable copy is in layer {}. An update without `layer` writes there, not to the copy shown",
            writable.as_str()
        ));
    }
    text
}

/// Builds the update request for `memory_update` arguments.
fn build_update_request(arguments: &serde_json::Value) -> Result<MemoryUpdateRequest, JsonRpcError> {
    let memory_id = arguments
        .get("memory_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "missing required parameter `memory_id`".to_string(),
        })?;

    let content = optional_string(arguments, "content")?;
    let memory_type = arguments.get("memory_type").and_then(|v| v.as_str()).map(String::from);
    let metadata = agent_metadata(arguments.get("metadata"))?;
    let remove_metadata = agent_remove_keys(arguments.get("remove_metadata"))?;
    let layer_id = optional_layer(arguments)?;

    Ok(MemoryUpdateRequest {
        content,
        memory_type,
        metadata,
        remove_metadata,
        layer_id,
        ..MemoryUpdateRequest::new(memory_id, "agent")
    })
}

async fn handle_memory_update(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let update_request = build_update_request(arguments)?;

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

    let mut text = format!(
        "Updated memory {} in layer {}",
        response.canonical_id,
        response.layer_id.as_str()
    );
    if !response.shadowed_by.is_empty() {
        text.push_str(&format!(
            ". A read prefers the copy in layer {}, not the one just written",
            layer_names(&response.shadowed_by)
        ));
    }
    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": text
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
    let layer_id = optional_layer(arguments)?;

    let delete_request = MemoryDeleteRequest {
        canonical_id: memory_id.to_string(),
        actor: "agent".to_string(),
        layer_id,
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
        if response.holder_layers.len() > 1 {
            format!(
                "Deleted memory {memory_id}. The ID was held by layers: {}",
                layer_names(&response.holder_layers)
            )
        } else {
            format!("Deleted memory {memory_id}")
        }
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
    let layer_id = optional_layer(arguments)?;

    let delete_all_request = MemoryDeleteAllRequest {
        actor: "agent".to_string(),
        layer_id,
        dry_run: false,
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

    let mut text = format!("Deleted {} memories", response.deleted_count);
    text.push_str(&excluded_note(&response.excluded_by_prefix));

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": text
        }]
    }))
}

async fn handle_memory_list(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let layer_id = optional_layer(arguments)?;

    let list_request = MemoryListRequest {
        layer_id,
        limit: None,
        after: None,
        after_layer: None,
        filter: filter_argument(arguments)?,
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

/// Renders the layers that hold a page, with their live section counts, versions and the writable mark.
fn page_holders_text(holders: &[PageHolderDto]) -> String {
    if holders.is_empty() {
        return "no visible layer".to_owned();
    }
    holders
        .iter()
        .map(|h| {
            let version = h
                .version
                .as_deref()
                .map_or_else(String::new, |v| format!(", version {v}"));
            let mark = if h.writable { " [your writable layer]" } else { "" };
            format!("{} ({} sections{version}){mark}", h.layer.as_str(), h.live_sections)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn page_flags_text(section: &PageSectionDto) -> Vec<String> {
    let mut flags = Vec::new();
    if section.order_unknown {
        flags.push("order unknown: the chunks do not all store their position".to_owned());
    }
    if section.probably_stale {
        flags.push("probably stale: an older chunk sits beside newer ones".to_owned());
    }
    if !section.unstripped.is_empty() {
        flags.push(format!(
            "unstripped: a chunk came back with its enrichment prefix ({})",
            section.unstripped.join(", ")
        ));
    }
    if section.non_contiguous {
        flags.push("non-contiguous: chunk positions skip a number".to_owned());
    }
    if section.heading_path_ambiguous {
        flags.push("heading path ambiguous: a title may hold ` > `".to_owned());
    }
    flags
}

/// The label of a section's citation line: `Citation` for an `elastane:` address, `Link` for any other entry.
fn page_citation_label(citation: &PageCitationDto) -> &'static str {
    if citation.kind == "link" { "Link" } else { "Citation" }
}

/// One citation or link and how it resolved, on one line.
fn page_citation_text(citation: &PageCitationDto) -> String {
    let is_link = citation.kind == "link";
    let address = match (&citation.target, &citation.fragment) {
        (Some(target), Some(fragment)) if !is_link => format!("{target}:{fragment}"),
        _ if citation.redacted => "a redacted entry".to_owned(),
        _ => citation.raw.clone(),
    };
    let mut text = format!("{address} is {}", citation.status);
    if is_link {
        if let Some(page) = &citation.page {
            text.push_str(&format!(" for page {page}"));
        }
        if let Some(section) = &citation.section {
            text.push_str(&format!(", section {section}"));
        }
        if let Some(how) = &citation.match_kind {
            text.push_str(&format!(", matched by {how}"));
        }
    }
    if let Some(layer) = &citation.layer {
        text.push_str(&format!(" in layer {}", layer.as_str()));
    }
    if citation.probably_stale {
        text.push_str(", probably stale");
    }
    if !citation.candidates.is_empty() {
        let named: Vec<String> = citation
            .candidates
            .iter()
            .map(|c| {
                let layers: Vec<&str> = c.layers.iter().map(|l| l.as_str()).collect();
                format!("{} (held by {})", c.page_key, layers.join(", "))
            })
            .collect();
        text.push_str(&format!(": {}", named.join("; ")));
    }
    match (&citation.successor, citation.status.as_str()) {
        (Some(successor), _) => text.push_str(&format!(", superseded by {successor}")),
        (None, "retired") => text.push_str(", no live successor found"),
        _ => {}
    }
    if let Some(note) = &citation.note {
        text.push_str(&format!(" ({note})"));
    }
    text
}

/// Renders a page: where it was read from, what else holds it, what it hides, and its sections.
fn format_page_get(response: &PageGetResponse) -> String {
    let mut text = format!("Page {}", response.page_key);
    if let Some(title) = &response.title {
        text.push_str(&format!(": {title}"));
    }
    if let Some(url) = &response.source_url {
        text.push_str(&format!("\nSource: {url}"));
    }
    text.push_str(&format!(
        "\nRead from layer {} (chosen by {}). Held by: {}",
        response.chosen_layer.as_str(),
        response.chosen_by,
        page_holders_text(&response.holders)
    ));
    if let Some(version) = &response.version {
        text.push_str(&format!("\nVersion: {version}"));
    }
    text.push_str(&format!(
        "\nSections: {} live, {} probably stale. Returned: {}",
        response.section_count,
        response.probably_stale_count,
        response.sections.len()
    ));
    if let Some(frontmatter) = &response.page_frontmatter {
        text.push_str(&format!(
            "\nFrontmatter, as stored. Keep it at the top of the page when you put it back:\n---\n{}\n---",
            frontmatter.trim_end()
        ));
    }
    if response.sections_without_cites > 0 {
        text.push_str(&format!(
            "\n{} returned sections carry no `cites` list, so their links are unknown. A full re-ingest adds it",
            response.sections_without_cites
        ));
    }
    if response.unparseable_ids > 0 {
        text.push_str(&format!(
            "\n{} ingested IDs form no page and are left out",
            response.unparseable_ids
        ));
    }
    for hidden in &response.hidden_decrees {
        text.push_str(&format!(
            "\nHidden decree: {} in layer {} ({}) is not in this version",
            hidden.canonical_id,
            hidden.layer.as_str(),
            hidden.strength
        ));
    }
    for section in &response.sections {
        text.push_str(&format!("\n\n--- section `{}` ---", section.anchor));
        let path = serde_json::to_string(&section.heading_path).unwrap_or_default();
        text.push_str(&format!("\nHeading path: {path}"));
        for flag in page_flags_text(section) {
            text.push_str(&format!("\nFlag, {flag}"));
        }
        let chunks: Vec<String> = section
            .chunks
            .iter()
            .map(|c| {
                if c.index_known {
                    c.canonical_id.clone()
                } else {
                    format!("{} (position unknown)", c.canonical_id)
                }
            })
            .collect();
        text.push_str(&format!("\nChunks: {}", chunks.join(", ")));
        for citation in &section.citations {
            text.push_str(&format!(
                "\n{}, {}",
                page_citation_label(citation),
                page_citation_text(citation)
            ));
        }
        text.push_str(&format!("\n\n{}", section.text));
    }
    text
}

/// Renders a page listing, one line per page, then the footer and the cursor.
///
/// A line holds the page key, the title and the summary. The layers that hold a page and its version are in `page_get`.
fn format_page_list(response: &PageListResponse) -> String {
    if response.pages.is_empty() && response.undecidable.is_empty() {
        return "No pages found".to_owned();
    }
    let mut lines: Vec<String> = response
        .pages
        .iter()
        .map(|p| {
            let mut line = format!("[{}]", p.page_key);
            if let Some(title) = &p.title {
                line.push_str(&format!(" {title}"));
            }
            if let Some(summary) = &p.summary {
                line.push_str(&format!(" - {summary}"));
            }
            line
        })
        .collect();
    let mut footer = Vec::new();
    let without_cites: usize = response.pages.iter().map(|p| p.sections_without_cites).sum();
    if without_cites > 0 {
        footer.push(format!(
            "{without_cites} sections on these pages carry no `cites` list, so their links are unknown. \
             A full re-ingest adds it"
        ));
    }
    if response.unparseable_ids > 0 {
        footer.push(format!(
            "{} ingested IDs form no page and are not listed",
            response.unparseable_ids
        ));
    }
    for page in &response.undecidable {
        footer.push(format!(
            "Not listed, cannot be read: {} ({})",
            page.page_key, page.reason
        ));
    }
    match &response.next_after {
        Some(cursor) => footer.push(format!("More pages. Pass `after`: {cursor}")),
        None => footer.push("End of the list".to_owned()),
    }
    lines.extend(footer);
    lines.join("\n")
}

/// Renders one entry of a backlinks row: the citing section, the link, and how it resolved.
fn backlink_entry_text(entry: &PageBacklinkEntryDto) -> String {
    let mut text = format!("  in section `{}`: {}", entry.section, entry.kind);
    if let Some(syntax) = &entry.syntax {
        text.push_str(&format!(" ({syntax})"));
    }
    if !entry.raw.is_empty() {
        text.push_str(&format!(" {}", entry.raw));
    }
    text.push_str(&format!(" is {}", entry.status));
    if let Some(how) = &entry.match_kind {
        text.push_str(&format!(", matched by {how}"));
    }
    if let Some(section) = &entry.target_section {
        text.push_str(&format!(", section {section}"));
    } else if let Some(fragment) = &entry.fragment {
        text.push_str(&format!(", fragment {fragment}"));
    }
    if let Some(page) = &entry.page {
        text.push_str(&format!(", for page {page}"));
    }
    match (&entry.successor, entry.status.as_str()) {
        (Some(successor), _) => text.push_str(&format!(", superseded by {successor}")),
        (None, "retired") => text.push_str(", no live successor found"),
        _ => {}
    }
    if let Some(note) = &entry.note {
        text.push_str(&format!(" ({note})"));
    }
    if entry.probably_stale {
        text.push_str(". The citing section is probably stale");
    }
    text
}

/// Renders the pages that link to a target, one block per citing page, then the footer and the cursor.
fn format_page_backlinks(response: &PageBacklinksResponse) -> String {
    let mut text = format!("Links to {}", response.page_key);
    if let Some(section) = &response.section {
        text.push_str(&format!(", section {section}"));
    }
    if !response.target_live {
        text.push_str(
            "\nNo visible layer holds this page live. The rows are the links that name its key, as retired or missing",
        );
    } else if let Some(layer) = &response.target_layer {
        text.push_str(&format!(
            "\nThe page is read from layer {}. Held by: {}",
            layer.as_str(),
            page_holders_text(&response.target_holders)
        ));
    }
    if !response.predecessors.is_empty() {
        text.push_str(&format!(
            "\nPages it replaced, whose links read retired: {}",
            response.predecessors.join(", ")
        ));
    }
    if response.predecessors_truncated {
        text.push_str(
            "\nThe walk over replaced pages hit its bound, so a link to an older name of this page may be missing",
        );
    }
    if response.rows.is_empty() {
        text.push_str("\nNo page links to it");
    }
    for row in &response.rows {
        text.push_str(&format!("\n\n[{}]", row.page_key));
        if let Some(title) = &row.title {
            text.push_str(&format!(" {title}"));
        }
        text.push_str(&format!(
            " (read from layer {}. Held by: {})",
            row.layer.as_str(),
            page_holders_text(&row.holders)
        ));
        for entry in &row.entries {
            text.push_str(&format!("\n{}", backlink_entry_text(entry)));
        }
    }
    let mut footer = Vec::new();
    if response.sections_without_cites > 0 {
        footer.push(format!(
            "{} sections carry no `cites` list, so their links are unknown. A full re-ingest adds it",
            response.sections_without_cites
        ));
    }
    if response.entries_withheld > 0 {
        footer.push(format!(
            "{} links could name this page but could not be resolved, so they are not listed. Read the citing page with \
             page_get to see why",
            response.entries_withheld
        ));
    }
    for page in &response.undecidable {
        footer.push(format!(
            "Not searched, cannot be read: {} ({})",
            page.page_key, page.reason
        ));
    }
    match &response.next_after {
        Some(cursor) => footer.push(format!("More pages. Pass `after`: {cursor}")),
        None => footer.push("End of the list".to_owned()),
    }
    text.push_str(&format!("\n\n{}", footer.join("\n")));
    text
}

/// Reads the optional `limit` argument.
fn optional_limit(arguments: &serde_json::Value) -> Result<Option<usize>, JsonRpcError> {
    match arguments.get("limit") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => {
            Ok(Some(value.as_u64().and_then(|n| usize::try_from(n).ok()).ok_or_else(
                || invalid_params("`limit` must be a non-negative integer".to_owned()),
            )?))
        }
    }
}

async fn handle_page_backlinks(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let target = optional_string(arguments, "target")?
        .ok_or_else(|| invalid_params("missing required parameter `target`".to_owned()))?;
    let request = PageBacklinksRequest {
        target,
        layer_id: optional_layer(arguments)?,
        after: optional_string(arguments, "after")?,
        limit: optional_limit(arguments)?,
    };

    let response_bytes = post_json_status(transport, "/page/backlinks", &request, session_id)
        .await
        .map_err(|failure| {
            internal_error(if failure.route_missing {
                BACKLINKS_UNSUPPORTED.to_owned()
            } else {
                failure.message
            })
        })?;
    let response: PageBacklinksResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page backlinks response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_backlinks(&response) }]
    }))
}

async fn handle_page_list(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = PageListRequest {
        layer_id: optional_layer(arguments)?,
        after: optional_string(arguments, "after")?,
        limit: optional_limit(arguments)?,
        namespace: optional_string(arguments, "namespace")?,
    };

    let response_bytes = post_json(transport, "/page/list", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PageListResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page list response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_list(&response) }]
    }))
}

async fn handle_page_get(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let target = optional_string(arguments, "target")?
        .ok_or_else(|| invalid_params("missing required parameter `target`".to_owned()))?;
    let request = PageGetRequest {
        target,
        anchor: optional_string(arguments, "anchor")?,
        layer_id: optional_layer(arguments)?,
    };

    let response_bytes = post_json(transport, "/page/get", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PageGetResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_get(&response) }]
    }))
}

/// Reads a required string argument. A missing or non-string value is refused, with `hint` after the name.
fn required_string(arguments: &serde_json::Value, name: &str, hint: &str) -> Result<String, JsonRpcError> {
    optional_string(arguments, name)?
        .ok_or_else(|| invalid_params(format!("missing required parameter `{name}`. {hint}")))
}

const EXPECTED_VERSION_HINT: &str = "Pass the `Version` that page_get shows for the copy in the layer you act on (your own layer unless you pass `layer`), or `absent` for a page that layer does not hold yet";

/// Says where a read of a page goes after a write, and which layers hold the page.
///
/// A default read picks the most authoritative holder, and the writer's layer is the least authoritative one. A writer
/// whose page is shadowed would otherwise read another layer's copy and conclude the write failed.
///
/// `written_layer_holds_page` is false after a delete. The layer written no longer holds the page, so there is no copy
/// of it to read there.
fn page_write_holding_text(
    written: &elastane_core::LayerId,
    written_layer_holds_page: bool,
    chosen: Option<&elastane_core::LayerId>,
    chosen_by: Option<&str>,
    holders: &[PageHolderDto],
    holders_error: Option<&str>,
) -> String {
    // The write landed. When the server could not read who holds the page, say so and do not guess.
    if let Some(error) = holders_error {
        return format!("Warning: {error}");
    }
    let read = match (chosen, chosen_by) {
        (Some(layer), by) if !written_layer_holds_page => format!(
            "A read of the page chooses layer {} (chosen by {}). Layer {} no longer holds the page.",
            layer.as_str(),
            by.unwrap_or("priority"),
            written.as_str()
        ),
        (Some(layer), _) if layer == written => {
            format!(
                "A read of the page chooses layer {}, the layer you wrote.",
                layer.as_str()
            )
        }
        (Some(layer), by) => format!(
            "A read of the page chooses layer {} (chosen by {}), not the layer you wrote. Read your own copy with \
            page_get and `layer` set to {}.",
            layer.as_str(),
            by.unwrap_or("priority"),
            written.as_str()
        ),
        (None, _) => "No visible layer holds the page now, or its version cannot be decided.".to_owned(),
    };
    format!("{read}\nHeld by: {}", page_holders_text(holders))
}

fn format_page_put(response: &PagePutResponse) -> String {
    let headline = match response.status.as_str() {
        "already_applied" => format!(
            "Page {} was already at this version in layer {}. Nothing was written.",
            response.page_key,
            response.layer.as_str()
        ),
        "unchanged" => format!(
            "Page {} in layer {} already held this text. Nothing changed.",
            response.page_key,
            response.layer.as_str()
        ),
        _ => format!("Wrote page {} to layer {}.", response.page_key, response.layer.as_str()),
    };
    let mut text = format!("{headline}\nVersion: {}", response.version);
    text.push_str(&format!(
        "\nSections: {} created, {} updated, {} unchanged, {} retired",
        response.sections_created, response.sections_updated, response.sections_unchanged, response.sections_retired
    ));
    text.push('\n');
    text.push_str(&page_write_holding_text(
        &response.layer,
        true,
        response.chosen_layer.as_ref(),
        response.chosen_by.as_deref(),
        &response.holders,
        response.holders_error.as_deref(),
    ));
    text
}

fn format_page_delete(response: &PageDeleteResponse) -> String {
    let headline = match response.status.as_str() {
        "already_applied" => format!(
            "Page {} was already deleted from layer {}. Nothing changed.",
            response.page_key,
            response.layer.as_str()
        ),
        _ => format!(
            "Deleted page {} from layer {}: {} sections retired.",
            response.page_key,
            response.layer.as_str(),
            response.sections_retired
        ),
    };
    let mut text = format!("{headline}\nVersion: {}\n", response.version);
    text.push_str(&page_write_holding_text(
        &response.layer,
        false,
        response.chosen_layer.as_ref(),
        response.chosen_by.as_deref(),
        &response.holders,
        response.holders_error.as_deref(),
    ));
    text
}

async fn handle_page_put(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = PagePutRequest {
        slug: required_string(arguments, "slug", "It names the page")?,
        markdown: required_string(arguments, "markdown", "It is the whole page")?,
        expected_version: required_string(arguments, "expected_version", EXPECTED_VERSION_HINT)?,
    };

    let response_bytes = post_json(transport, "/page/put", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PagePutResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page put response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_put(&response) }]
    }))
}

async fn handle_page_delete(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = PageDeleteRequest {
        slug: required_string(arguments, "slug", "It names the page")?,
        expected_version: required_string(arguments, "expected_version", EXPECTED_VERSION_HINT)?,
        layer_id: optional_layer(arguments)?,
    };

    let response_bytes = post_json(transport, "/page/delete", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PageDeleteResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page delete response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_delete(&response) }]
    }))
}

fn format_page_rename(response: &PageRenameResponse) -> String {
    let headline = match response.status.as_str() {
        "already_applied" => format!(
            "Page {} was already renamed to {} in layer {}. Nothing was written.",
            response.old_page_key,
            response.page_key,
            response.layer.as_str()
        ),
        _ => format!(
            "Renamed page {} to {} in layer {}: {} sections moved. The old sections are retired.",
            response.old_page_key,
            response.page_key,
            response.layer.as_str(),
            response.sections_moved
        ),
    };
    // The reply describes the new slug. The layer written holds it, and the old slug is retired there.
    let mut text = format!("{headline}\nVersion: {}\n", response.version);
    text.push_str(&page_write_holding_text(
        &response.layer,
        true,
        response.chosen_layer.as_ref(),
        response.chosen_by.as_deref(),
        &response.holders,
        response.holders_error.as_deref(),
    ));
    text
}

fn format_page_restore(response: &PageRestoreResponse) -> String {
    let headline = match response.status.as_str() {
        "already_applied" => format!(
            "Page {} was already restored to this version in layer {}. Nothing was written.",
            response.page_key,
            response.layer.as_str()
        ),
        "unchanged" => format!(
            "Page {} in layer {} already held that version. Nothing changed.",
            response.page_key,
            response.layer.as_str()
        ),
        _ => format!(
            "Restored page {} in layer {}.",
            response.page_key,
            response.layer.as_str()
        ),
    };
    let mut text = format!("{headline}\nVersion: {}", response.version);
    text.push_str(&format!(
        "\nSections: {} created, {} updated, {} unchanged, {} retired\n",
        response.sections_created, response.sections_updated, response.sections_unchanged, response.sections_retired
    ));
    text.push_str(&page_write_holding_text(
        &response.layer,
        true,
        response.chosen_layer.as_ref(),
        response.chosen_by.as_deref(),
        &response.holders,
        response.holders_error.as_deref(),
    ));
    text
}

async fn handle_page_rename(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = PageRenameRequest {
        old_slug: required_string(arguments, "old_slug", "It names the page to rename")?,
        new_slug: required_string(arguments, "new_slug", "It is the page's new name")?,
        expected_version: required_string(arguments, "expected_version", EXPECTED_VERSION_HINT)?,
        layer_id: optional_layer(arguments)?,
    };

    let response_bytes = post_json(transport, "/page/rename", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PageRenameResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page rename response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_rename(&response) }]
    }))
}

async fn handle_page_restore(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let request = PageRestoreRequest {
        slug: required_string(arguments, "slug", "It names the page")?,
        to_version: required_string(
            arguments,
            "to_version",
            "It is the `Version` of the past version to write again",
        )?,
        expected_version: required_string(arguments, "expected_version", EXPECTED_VERSION_HINT)?,
        layer_id: optional_layer(arguments)?,
    };

    let response_bytes = post_json(transport, "/page/restore", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PageRestoreResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page restore response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_restore(&response) }]
    }))
}

fn format_page_publish(response: &PagePublishResponse) -> String {
    let headline = match response.status.as_str() {
        "already_applied" => format!(
            "Page {} was already published to layer {} at this version. Nothing was written.",
            response.page_key,
            response.layer.as_str()
        ),
        "unchanged" => format!(
            "Page {} in layer {} already held this text. Nothing changed.",
            response.page_key,
            response.layer.as_str()
        ),
        _ => format!(
            "Published page {} to layer {}.",
            response.page_key,
            response.layer.as_str()
        ),
    };
    let mut text = format!("{headline}\nVersion: {}", response.version);
    text.push_str(&format!(
        "\nSections: {} created, {} updated, {} unchanged, {} retired\n",
        response.sections_created, response.sections_updated, response.sections_unchanged, response.sections_retired
    ));
    text.push_str(&page_write_holding_text(
        &response.layer,
        true,
        response.chosen_layer.as_ref(),
        response.chosen_by.as_deref(),
        &response.holders,
        response.holders_error.as_deref(),
    ));
    text
}

async fn handle_page_publish(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let layer_argument = |name: &str, hint: &str| -> Result<elastane_core::LayerId, JsonRpcError> {
        let value = required_string(arguments, name, hint)?;
        elastane_core::LayerId::new(&value).map_err(|e| invalid_params(format!("invalid `{name}` `{value}`: {e}")))
    };
    let request = PagePublishRequest {
        slug: required_string(arguments, "slug", "It names the page")?,
        to_layer: layer_argument("to_layer", "It names the layer to publish into")?,
        expected_version: required_string(
            arguments,
            "expected_version",
            "Pass the `Version` that page_get shows for the `to_layer` copy, or `absent` for a first publish",
        )?,
        expected_source_version: required_string(
            arguments,
            "expected_source_version",
            "Pass the `Version` that page_get shows for the layer you publish from",
        )?,
        from_layer: match optional_string(arguments, "from_layer")? {
            Some(value) => Some(
                elastane_core::LayerId::new(&value)
                    .map_err(|e| invalid_params(format!("invalid `from_layer` `{value}`: {e}")))?,
            ),
            None => None,
        },
    };

    let response_bytes = post_json(transport, "/page/publish", &request, session_id)
        .await
        .map_err(internal_error)?;
    let response: PagePublishResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| internal_error(format!("failed to parse page publish response: {e}")))?;

    Ok(serde_json::json!({
        "content": [{ "type": "text", "text": format_page_publish(&response) }]
    }))
}

/// Builds the batch request for `memory_add_batch` arguments.
///
/// Every item needs a string `content`. A missing or non-string `content` is an error that names
/// the item. The batch carries the write-contract revision when any item has agent metadata or a
/// `canonical_id` field, so an old server refuses it instead of storing the keys wrongly.
fn build_batch_request(arguments: &serde_json::Value) -> Result<MemoryAddBatchRequest, JsonRpcError> {
    let items_val = arguments.get("items").ok_or_else(|| JsonRpcError {
        code: -32602,
        message: "missing required parameter `items`".to_string(),
    })?;

    let items_arr = items_val.as_array().ok_or_else(|| JsonRpcError {
        code: -32602,
        message: "`items` must be an array".to_string(),
    })?;

    let mut needs_revision = false;
    let mut items: Vec<MemoryAddRequest> = Vec::with_capacity(items_arr.len());
    for (i, item) in items_arr.iter().enumerate() {
        let content = item
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid_params(format!("items[{i}]: missing required string `content`")))?
            .to_string();
        let memory_type = item.get("memory_type").and_then(|v| v.as_str()).map(String::from);
        let canonical_id =
            optional_string(item, "canonical_id").map_err(|e| invalid_params(format!("items[{i}]: {}", e.message)))?;
        let metadata =
            agent_metadata(item.get("metadata")).map_err(|e| invalid_params(format!("items[{i}]: {}", e.message)))?;
        needs_revision |= canonical_id.is_some() || metadata.is_some();
        items.push(MemoryAddRequest {
            content,
            canonical_id,
            layer_id: None,
            actor: "agent".to_string(),
            memory_type,
            metadata,
            infer: None,
            decree_strength: None,
            write_revision: None,
            coordinates: None,
        });
    }

    Ok(MemoryAddBatchRequest {
        items,
        ingestion_run: None,
        dry_run: false,
        write_revision: needs_revision.then_some(WRITE_REVISION),
        routing: None,
        tip: None,
        doc_files: Vec::new(),
        form_migration: None,
    })
}

async fn handle_memory_add_batch(
    transport: &Transport,
    session_id: Option<&str>,
    arguments: &serde_json::Value,
) -> Result<serde_json::Value, JsonRpcError> {
    let batch_request = build_batch_request(arguments)?;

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

/// One line per layer, then one indented line per ID namespace, then the timeline size.
///
/// A rewrite of a node retires its earlier copy and nothing purges it, so the retired counts show how much a layer has
/// grown.
fn layer_stats_lines(stats: &MemoryStatsResponse) -> Vec<String> {
    let mut lines = Vec::new();
    for layer in &stats.per_layer {
        lines.push(format!(
            "  {}: {} live, {} retired",
            layer.layer_id.as_str(),
            layer.count,
            layer.retired
        ));
        for namespace in &layer.namespaces {
            lines.push(format!(
                "    {}: {} live, {} retired",
                namespace.namespace, namespace.live, namespace.retired
            ));
        }
    }
    if let Some(bytes) = stats.timeline_bytes {
        lines.push(format!("Timeline database: {bytes} bytes"));
    }
    lines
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
    lines.extend(layer_stats_lines(&response));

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

    let mut text = format!(
        "Summarized {} memories into {} in layer {}",
        response.original_count,
        response.summarized_count,
        response.layer_id.as_str()
    );
    text.push_str(&excluded_note(&response.excluded_by_prefix));
    text.push_str(&decreed_note(response.excluded_decreed));

    Ok(serde_json::json!({
        "content": [{
            "type": "text",
            "text": text
        }]
    }))
}

/// The sentence that tells a caller summarize left decreed memories live. It is empty when none were left.
fn decreed_note(excluded_decreed: usize) -> String {
    if excluded_decreed == 0 {
        return String::new();
    }
    format!(
        ". Left live because they carry a decree, or a decree strength the server cannot read: {excluded_decreed}. \
         `elastane memory clear-decree` makes a node summarizable"
    )
}

/// The sentences that tell a caller a layer-wide call left ingested and page nodes alone. Each prefix names the path
/// that owns its removal. It is empty when none were left.
fn excluded_note(excluded_by_prefix: &std::collections::BTreeMap<String, usize>) -> String {
    if excluded_by_prefix.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = excluded_by_prefix
        .iter()
        .map(|(prefix, count)| {
            let remedy = elastane_core::memory_tool_refusal(prefix).map_or("", |r| r.remedy);
            format!("{count} under `{prefix}`. {remedy}")
        })
        .collect();
    format!(". Left alone because a pipeline owns them: {}", parts.join(". "))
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
                "Internalized {} into layer {} (edges: {}, dropped: {}, commit source keys discarded: {})",
                response.canonical_id,
                target_layer_id,
                response.edges_imported,
                response.dropped_edges.len(),
                crate::memory_cmd::discarded_count_text(response.discarded_commit_sources),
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
        "page_list" => handle_page_list(transport, session_id, arguments).await,
        "page_get" => handle_page_get(transport, session_id, arguments).await,
        "page_backlinks" => handle_page_backlinks(transport, session_id, arguments).await,
        "page_put" => handle_page_put(transport, session_id, arguments).await,
        "page_delete" => handle_page_delete(transport, session_id, arguments).await,
        "page_rename" => handle_page_rename(transport, session_id, arguments).await,
        "page_restore" => handle_page_restore(transport, session_id, arguments).await,
        "page_publish" => handle_page_publish(transport, session_id, arguments).await,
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
            for line in layer_stats_lines(&stats) {
                text.push_str(&line);
                text.push('\n');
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
   Memories under `ingest:`, `wiki:page:` and `page:` belong to ingestion and the page tools. \
`memory_update` and `memory_delete` refuse them, and `memory_delete_all` and `memory_summarize` leave them alone. \
Use `page_put` and `page_delete` for wiki pages. An operator retires ingested content with `elastane retire`.\n\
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
                    page_list_tool_definition(),
                    page_get_tool_definition(),
                    page_backlinks_tool_definition(),
                    page_put_tool_definition(),
                    page_delete_tool_definition(),
                    page_rename_tool_definition(),
                    page_restore_tool_definition(),
                    page_publish_tool_definition(),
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
        assert_eq!(tools.len(), 23);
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
        assert!(names.contains(&"page_list"));
        assert!(names.contains(&"page_get"));
        assert!(names.contains(&"page_backlinks"));
        assert!(names.contains(&"page_put"));
        assert!(names.contains(&"page_delete"));
        assert!(names.contains(&"page_rename"));
        assert!(names.contains(&"page_restore"));
        assert!(names.contains(&"page_publish"));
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

    // ── agent metadata keys ─────────────────────────────────────────

    #[test]
    fn agent_keys_are_stored_under_meta() {
        assert_eq!(agent_storage_key("priority").unwrap(), "meta.priority");
        assert_eq!(agent_storage_key("a-b_c9").unwrap(), "meta.a-b_c9");
        assert_eq!(agent_storage_key("9lives").unwrap(), "meta.9lives");
        let at_cap = "a".repeat(MAX_AGENT_KEY_BYTES);
        assert_eq!(agent_storage_key(&at_cap).unwrap(), format!("meta.{at_cap}"));
    }

    #[test]
    fn agent_keys_that_do_not_fit_are_refused_not_folded() {
        for bad in [
            "",
            "Priority",
            "with.dot",
            "with space",
            "-leading",
            "_leading",
            "ünï",
            "slash/key",
        ] {
            let err = agent_storage_key(bad).unwrap_err();
            assert_eq!(err.code, -32602, "{bad}");
            assert!(err.message.contains("not allowed"), "{bad}: {}", err.message);
        }
        let err = agent_storage_key(&"a".repeat(MAX_AGENT_KEY_BYTES + 1)).unwrap_err();
        assert!(err.message.contains("128 byte cap"), "{}", err.message);
    }

    #[test]
    fn a_meta_prefixed_key_is_told_to_drop_the_prefix() {
        let err = agent_storage_key("meta.priority").unwrap_err();
        assert!(err.message.contains("drop the prefix"), "{}", err.message);
        assert!(err.message.contains("meta.priority"), "{}", err.message);
        // The stored form never doubles up.
        assert!(agent_storage_key("meta.meta.priority").is_err());
    }

    #[test]
    fn metadata_arguments_map_every_key_and_keep_values_typed() {
        let mapped = agent_metadata(Some(&serde_json::json!({
            "count": 5, "tags": ["a", "b"], "nested": { "k": true }
        })))
        .unwrap()
        .unwrap();
        assert_eq!(mapped["meta.count"], serde_json::json!(5));
        assert_eq!(mapped["meta.tags"], serde_json::json!(["a", "b"]));
        assert_eq!(mapped["meta.nested"], serde_json::json!({ "k": true }));
        assert!(agent_metadata(None).unwrap().is_none());
        // An empty object is present, so the server can refuse it with `infer`.
        assert_eq!(
            agent_metadata(Some(&serde_json::json!({}))).unwrap(),
            Some(Default::default())
        );
        assert!(agent_metadata(Some(&serde_json::json!("text"))).is_err());
        assert!(agent_metadata(Some(&serde_json::json!({ "bad key": 1 }))).is_err());
    }

    #[test]
    fn remove_metadata_arguments_use_the_same_mapping() {
        assert_eq!(
            agent_remove_keys(Some(&serde_json::json!(["a", "b-c"]))).unwrap(),
            Some(vec!["meta.a".to_owned(), "meta.b-c".to_owned()])
        );
        assert!(agent_remove_keys(None).unwrap().is_none());
        assert!(agent_remove_keys(Some(&serde_json::json!("a"))).is_err());
        assert!(agent_remove_keys(Some(&serde_json::json!([1]))).is_err());
        let err = agent_remove_keys(Some(&serde_json::json!(["meta.a"]))).unwrap_err();
        assert!(err.message.contains("drop the prefix"), "{}", err.message);
    }

    #[test]
    fn a_bad_layer_argument_is_a_loud_error_not_a_panic() {
        assert!(optional_layer(&serde_json::json!({})).unwrap().is_none());
        assert_eq!(
            optional_layer(&serde_json::json!({ "layer": "alice" }))
                .unwrap()
                .unwrap()
                .as_str(),
            "alice"
        );
        // An empty layer ID is the one a layer ID refuses. It used to panic.
        let err = optional_layer(&serde_json::json!({ "layer": "" })).unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("must not be empty"), "{}", err.message);
        assert!(optional_layer(&serde_json::json!({ "layer": 5 })).is_err());
    }

    // ── batch request ───────────────────────────────────────────────

    #[test]
    fn batch_refuses_an_item_without_content_instead_of_storing_an_empty_one() {
        for items in [
            serde_json::json!([{ "memory_type": "semantic" }]),
            serde_json::json!([{ "content": "ok" }, {}]),
            serde_json::json!([{ "content": 5 }]),
        ] {
            let err = build_batch_request(&serde_json::json!({ "items": items })).unwrap_err();
            assert_eq!(err.code, -32602);
            assert!(err.message.contains("content"), "{}", err.message);
            assert!(err.message.contains("items["), "{}", err.message);
        }
        let err = build_batch_request(&serde_json::json!({ "items": [{ "content": "ok" }, {}] })).unwrap_err();
        assert!(err.message.contains("items[1]"), "{}", err.message);
    }

    #[test]
    fn batch_sets_the_revision_only_when_an_item_has_metadata_or_an_id() {
        let plain =
            build_batch_request(&serde_json::json!({ "items": [{ "content": "a" }, { "content": "b" }] })).unwrap();
        assert_eq!(plain.write_revision, None);
        assert!(plain.items.iter().all(|i| i.write_revision.is_none()));

        for item in [
            serde_json::json!({ "content": "a", "canonical_id": "notes:a" }),
            serde_json::json!({ "content": "a", "metadata": { "k": 1 } }),
            serde_json::json!({ "content": "a", "metadata": {} }),
        ] {
            let request = build_batch_request(&serde_json::json!({ "items": [{ "content": "plain" }, item] })).unwrap();
            assert_eq!(request.write_revision, Some(WRITE_REVISION));
            // The revision belongs to the batch, never to an item.
            assert!(request.items.iter().all(|i| i.write_revision.is_none()));
        }
    }

    #[test]
    fn batch_items_carry_the_id_field_and_mapped_metadata() {
        let request = build_batch_request(&serde_json::json!({ "items": [{
            "content": "a", "canonical_id": "notes:a", "memory_type": "episodic",
            "metadata": { "priority": "high" }
        }]}))
        .unwrap();
        let item = &request.items[0];
        assert_eq!(item.canonical_id.as_deref(), Some("notes:a"));
        assert_eq!(item.memory_type.as_deref(), Some("episodic"));
        assert_eq!(
            item.metadata.as_ref().unwrap()["meta.priority"],
            serde_json::json!("high")
        );
        assert_eq!(item.layer_id, None);

        let err = build_batch_request(&serde_json::json!({ "items": [{
            "content": "a", "metadata": { "meta.x": 1 }
        }]}))
        .unwrap_err();
        assert!(
            err.message.contains("items[0]") && err.message.contains("drop the prefix"),
            "{}",
            err.message
        );
    }

    // ── collision message, pinned on both sides ─────────────────────

    #[test]
    fn the_collision_hint_matches_the_servers_message_text() {
        // What the server sends for a taken ID, as the bridge sees it after `post_json` adds the
        // status line.
        let server_error = elastane_core::Error::NodeAlreadyExists {
            canonical_id: "notes:taken".to_owned(),
        };
        let seen = format!("server returned 409 Conflict: {server_error}");
        let hinted = with_collision_hint(seen.clone());
        assert!(hinted.starts_with(&seen));
        assert!(hinted.contains("memory_update"), "{hinted}");
        assert!(hinted.contains("memory_add_batch"), "{hinted}");
    }

    #[test]
    fn a_409_that_is_not_a_collision_gets_no_hint() {
        // A binding decree also returns 409. The bridge keys on the text.
        let decree = "server returned 409 Conflict: write blocked by a binding decree in layer shared".to_owned();
        assert_eq!(with_collision_hint(decree.clone()), decree);
    }

    // ── requests the tools build ────────────────────────────────────

    #[test]
    fn an_update_request_always_serializes_the_write_revision() {
        let request = build_update_request(&serde_json::json!({ "memory_id": "notes:a" })).unwrap();
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["write_revision"], serde_json::json!(WRITE_REVISION));
        // An absent content is omitted, which an old server rejects loudly.
        assert!(json.get("content").is_none());
    }

    #[test]
    fn tool_schemas_expose_the_new_fields() {
        let prop = |tool: serde_json::Value, name: &str| tool["inputSchema"]["properties"][name].clone();
        let add = memory_add_tool_definition();
        assert!(prop(add.clone(), "canonical_id").is_object());
        assert!(prop(add.clone(), "metadata").is_object());

        let batch = memory_add_batch_tool_definition();
        let item = &batch["inputSchema"]["properties"]["items"]["items"]["properties"];
        assert!(item["canonical_id"].is_object());
        assert!(item["metadata"].is_object());

        let update = memory_update_tool_definition();
        for name in ["metadata", "remove_metadata", "layer", "content"] {
            assert!(prop(update.clone(), name).is_object(), "{name}");
        }
        assert_eq!(update["inputSchema"]["required"], serde_json::json!(["memory_id"]));

        let delete = memory_delete_tool_definition();
        assert!(prop(delete, "layer").is_object());
    }

    #[test]
    fn tool_descriptions_state_replace_versus_merge_and_the_key_namespaces() {
        let description = |tool: serde_json::Value| tool["description"].as_str().unwrap().to_owned();
        let batch = description(memory_add_batch_tool_definition());
        assert!(batch.contains("Batch replaces"), "{batch}");
        assert!(batch.contains("namespaced IDs"), "{batch}");
        assert!(batch.contains("consensus can fire across layers"), "{batch}");
        let update = description(memory_update_tool_definition());
        assert!(update.contains("Update merges"), "{update}");
        assert!(!update.contains("replaced in the layer that owns it"), "{update}");
        let add = description(memory_add_tool_definition());
        assert!(add.contains("consensus can fire across layers"), "{add}");
        let key_help = memory_add_tool_definition()["inputSchema"]["properties"]["metadata"]["description"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            key_help.contains("meta.<key>") && key_help.contains("CLI keys stay bare"),
            "{key_help}"
        );
        // The extract description no longer promises what it did not show.
        let extract = description(memory_extract_tool_definition());
        assert!(extract.contains("meta.*"), "{extract}");
    }

    // ── extract rendering ───────────────────────────────────────────

    fn extract_response(properties: serde_json::Value) -> MemoryExtractResponse {
        MemoryExtractResponse {
            canonical_id: "notes:a".to_owned(),
            content: "body text".to_owned(),
            source_layer: elastane_core::LayerId::new("shared").unwrap(),
            properties: serde_json::from_value(properties).unwrap(),
            holder_layers: vec![
                elastane_core::LayerId::new("shared").unwrap(),
                elastane_core::LayerId::new("alice").unwrap(),
            ],
            writable_layer: Some(elastane_core::LayerId::new("alice").unwrap()),
        }
    }

    #[test]
    fn extract_shows_meta_keys_as_plain_json_and_hides_server_keys() {
        let response = extract_response(serde_json::json!({
            "body": { "String": "body text" },
            "meta.priority": { "String": "high" },
            "meta.count": { "Int64": 3 },
            "meta.tags": { "List": [{ "String": "a" }, { "String": "b" }] },
            "meta.nested": { "Map": { "k": { "Bool": true } } },
            "meta.nothing": "Null",
            "source_file": { "String": "bare.md" },
            "_decree_strength": { "String": "binding" },
        }));
        let text = format_extract(&response);
        assert!(text.starts_with("[notes:a] (layer: shared) body text"), "{text}");
        assert!(text.contains("\nmeta.count: 3"), "{text}");
        assert!(text.contains("\nmeta.priority: \"high\""), "{text}");
        assert!(text.contains("\nmeta.tags: [\"a\",\"b\"]"), "{text}");
        assert!(text.contains("\nmeta.nested: {\"k\":true}"), "{text}");
        assert!(text.contains("\nmeta.nothing: null"), "{text}");
        assert!(
            !text.contains("source_file") && !text.contains("_decree_strength"),
            "{text}"
        );
        // Keys sort, so a repeat call prints the same text.
        assert!(text.find("meta.count").unwrap() < text.find("meta.priority").unwrap());
    }

    #[test]
    fn extract_names_the_other_holders_and_the_writable_copy() {
        let text = format_extract(&extract_response(serde_json::json!({})));
        assert!(text.contains("held by layers: shared, alice"), "{text}");
        assert!(text.contains("writable copy is in layer alice"), "{text}");

        let mut single = extract_response(serde_json::json!({}));
        single.holder_layers.truncate(1);
        single.writable_layer = None;
        let text = format_extract(&single);
        assert!(
            !text.contains("held by layers") && !text.contains("writable copy"),
            "{text}"
        );
    }

    // ── handlers against a running server ───────────────────────────

    use crate::serve::test_support::spawn_server_with_setup;

    fn tool_text(result: &serde_json::Value) -> String {
        result["content"][0]["text"].as_str().unwrap().to_owned()
    }

    async fn read_memory(transport: &Transport, id: &str) -> String {
        tool_text(
            &handle_memory_extract(transport, None, &serde_json::json!({ "memory_id": id }))
                .await
                .unwrap(),
        )
    }

    /// Stores a token in the registry and returns it. Delete always needs one, and a registry with
    /// a token asks every data-plane call for it.
    fn seed_token(dir: &Path, identity: &str) -> String {
        let hierarchy = crate::serve::load_locked_hierarchy(dir).unwrap();
        let manager = elastane_engine::DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        let raw = elastane_core::generate_token();
        let hash = elastane_core::hash_token(&raw);
        manager
            .registry()
            .unwrap()
            .store_token(&hash, &format!("token-{identity}"), identity, Default::default())
            .unwrap();
        raw
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tools_write_name_merge_read_and_delete_a_memory_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        let token = seed_token(dir.path(), "agent@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), Some(token));

        let added = handle_memory_add(
            &transport,
            None,
            &serde_json::json!({
                "content": "ship it", "canonical_id": "notes:mcp:one",
                "metadata": { "priority": "high", "count": 3, "tags": ["a", "b"] }
            }),
        )
        .await
        .unwrap();
        assert!(tool_text(&added).contains("notes:mcp:one"), "{added}");

        // A second add of the same ID is a collision, with the bridge's hint.
        let err = handle_memory_add(
            &transport,
            None,
            &serde_json::json!({ "content": "again", "canonical_id": "notes:mcp:one" }),
        )
        .await
        .unwrap_err();
        assert!(
            err.message.contains(elastane_core::NODE_ALREADY_EXISTS_MESSAGE),
            "{}",
            err.message
        );
        assert!(err.message.contains("memory_update"), "{}", err.message);
        assert!(err.message.contains("memory_add_batch"), "{}", err.message);

        let text = read_memory(&transport, "notes:mcp:one").await;
        assert!(text.contains("ship it"), "{text}");
        assert!(text.contains("meta.priority: \"high\""), "{text}");
        assert!(text.contains("meta.count: 3"), "{text}");
        assert!(text.contains("meta.tags: [\"a\",\"b\"]"), "{text}");

        // Update merges: one key changes, the rest stay, and the content stays.
        handle_memory_update(
            &transport,
            None,
            &serde_json::json!({ "memory_id": "notes:mcp:one", "metadata": { "priority": "low" } }),
        )
        .await
        .unwrap();
        let text = read_memory(&transport, "notes:mcp:one").await;
        assert!(text.contains("ship it"), "{text}");
        assert!(text.contains("meta.priority: \"low\""), "{text}");
        assert!(text.contains("meta.count: 3"), "{text}");

        handle_memory_update(
            &transport,
            None,
            &serde_json::json!({ "memory_id": "notes:mcp:one", "remove_metadata": ["count", "tags"] }),
        )
        .await
        .unwrap();
        let text = read_memory(&transport, "notes:mcp:one").await;
        assert!(!text.contains("meta.count") && !text.contains("meta.tags"), "{text}");
        assert!(text.contains("meta.priority"), "{text}");

        // A read-back key passed with its prefix is refused before any request.
        let err = handle_memory_update(
            &transport,
            None,
            &serde_json::json!({ "memory_id": "notes:mcp:one", "metadata": { "meta.priority": "x" } }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("drop the prefix"), "{}", err.message);

        // An update that changes nothing is the server's loud refusal.
        let err = handle_memory_update(&transport, None, &serde_json::json!({ "memory_id": "notes:mcp:one" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("changes nothing"), "{}", err.message);

        let deleted = handle_memory_delete(&transport, None, &serde_json::json!({ "memory_id": "notes:mcp:one" }))
            .await
            .unwrap();
        assert!(
            tool_text(&deleted).starts_with("Deleted memory notes:mcp:one"),
            "{deleted}"
        );
        let err = handle_memory_extract(&transport, None, &serde_json::json!({ "memory_id": "notes:mcp:one" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("memory not found"), "{}", err.message);
    }

    /// Creates a layer and writes a two-section page into it. The manager is dropped before the server opens the
    /// directory.
    fn seed_page(dir: &Path) {
        let hierarchy = crate::serve::load_locked_hierarchy(dir).unwrap();
        let tier = hierarchy.tiers()[0].clone();
        let mut manager = elastane_engine::DatabaseManager::open_with_registry(dir, hierarchy).unwrap();
        manager
            .create_layer(
                &elastane_core::LayerId::new("docs").unwrap(),
                "docs",
                &tier,
                None,
                &Default::default(),
            )
            .unwrap();
        let stack = manager.build_layer_stack().unwrap();
        let layer = stack.get_layer("docs").unwrap();
        for (anchor, ordinal, text) in [("intro", 0, "Intro text."), ("usage", 1, "Usage text.")] {
            let string = |s: &str| grafeo::Value::String(s.into());
            let props = std::collections::HashMap::from([
                (
                    "canonical_id".to_owned(),
                    string(&format!("ingest:doc:docs:guide.md:{anchor}")),
                ),
                ("body".to_owned(), string(text)),
                ("ordinal".to_owned(), string(&ordinal.to_string())),
                ("sub_chunk_index".to_owned(), string("0")),
                ("body_offset".to_owned(), string("0")),
                ("heading_path".to_owned(), string("Guide")),
                ("title".to_owned(), string("The Guide")),
                ("source_url".to_owned(), string("https://wiki.example/guide")),
            ]);
            layer.insert_node("Memory", props).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn page_backlinks_answers_through_the_server_and_refuses_bad_arguments() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        seed_page(dir.path());
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), None);

        let text = tool_text(
            &handle_page_backlinks(
                &transport,
                None,
                &serde_json::json!({ "target": "ingest:doc:docs:guide.md" }),
            )
            .await
            .unwrap(),
        );
        assert!(text.starts_with("Links to ingest:doc:docs:guide.md\n"), "{text}");
        assert!(text.contains("No page links to it"), "{text}");
        assert!(text.contains("2 sections carry no `cites` list"), "{text}");
        assert!(text.contains("End of the list"), "{text}");

        let err = handle_page_backlinks(&transport, None, &serde_json::json!({ "target": "notes:plain" }))
            .await
            .unwrap_err();
        assert!(
            err.message.contains("neither a page key nor a section ID"),
            "{}",
            err.message
        );
        let err = handle_page_backlinks(&transport, None, &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(err.message.contains("`target`"), "{}", err.message);
        let err = handle_page_backlinks(
            &transport,
            None,
            &serde_json::json!({ "target": "ingest:doc:docs:guide.md", "limit": "ten" }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("`limit`"), "{}", err.message);
    }

    #[test]
    fn a_backlinks_listing_shows_each_entry_the_footer_and_the_cursor() {
        let layer = |name: &str| elastane_core::LayerId::new(name).unwrap();
        let entry = |section: &str, status: &str| PageBacklinkEntryDto {
            section: section.to_owned(),
            kind: "link".to_owned(),
            syntax: Some("wiki".to_owned()),
            match_kind: Some("filename".to_owned()),
            fragment: None,
            raw: "[[guide]]".to_owned(),
            status: status.to_owned(),
            page: None,
            target_section: None,
            successor: None,
            note: None,
            probably_stale: false,
        };
        let mut stale = entry("two", "retired");
        stale.successor = Some("ingest:doc:docs:new.md:intro".to_owned());
        stale.probably_stale = true;
        let text = format_page_backlinks(&PageBacklinksResponse {
            page_key: "ingest:doc:docs:new.md".to_owned(),
            section: None,
            target_live: true,
            target_layer: Some(layer("shared")),
            target_holders: vec![holder("shared", 1, None, false)],
            predecessors: vec!["ingest:doc:docs:old.md".to_owned()],
            predecessors_truncated: true,
            entries_withheld: 2,
            rows: vec![elastane_protocol::PageBacklinkDto {
                page_key: "ingest:doc:docs:a.md".to_owned(),
                title: Some("A".to_owned()),
                layer: layer("shared"),
                holders: vec![holder("shared", 2, None, false)],
                entries: vec![entry("one", "resolved"), stale],
            }],
            next_after: Some("ingest:doc:docs:a.md".to_owned()),
            sections_without_cites: 4,
            undecidable: Vec::new(),
        });
        for line in [
            "Pages it replaced, whose links read retired: ingest:doc:docs:old.md",
            "[ingest:doc:docs:a.md] A (read from layer shared. Held by: shared (2 sections))\n",
            "  in section `one`: link (wiki) [[guide]] is resolved, matched by filename\n",
            "is retired, matched by filename, superseded by ingest:doc:docs:new.md:intro. The citing section is probably stale",
            "4 sections carry no `cites` list",
            "hit its bound, so a link to an older name",
            "2 links could name this page but could not be resolved",
            "(read from layer shared. Held by: ",
            "More pages. Pass `after`: ingest:doc:docs:a.md",
        ] {
            assert!(text.contains(line), "missing {line}: {text}");
        }
        let gone = format_page_backlinks(&PageBacklinksResponse {
            page_key: "ingest:doc:docs:gone.md".to_owned(),
            section: Some("intro".to_owned()),
            target_live: false,
            target_layer: None,
            target_holders: Vec::new(),
            predecessors: Vec::new(),
            predecessors_truncated: false,
            entries_withheld: 0,
            rows: Vec::new(),
            next_after: None,
            sections_without_cites: 0,
            undecidable: Vec::new(),
        });
        assert!(gone.contains("section intro"), "{gone}");
        assert!(gone.contains("No visible layer holds this page live"), "{gone}");
    }

    #[test]
    fn the_backlinks_tool_schema_declares_its_arguments() {
        let definition = page_backlinks_tool_definition();
        assert_eq!(definition["inputSchema"]["required"], serde_json::json!(["target"]));
        for name in ["target", "layer", "after", "limit"] {
            assert!(definition["inputSchema"]["properties"][name].is_object(), "{name}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn page_tools_list_and_read_a_page_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        seed_page(dir.path());
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), None);

        let listed = tool_text(
            &handle_page_list(&transport, None, &serde_json::json!({}))
                .await
                .unwrap(),
        );
        assert!(
            listed.starts_with("[ingest:doc:docs:guide.md] The Guide - Intro text.\n"),
            "{listed}"
        );
        assert!(
            listed.contains("2 sections on these pages carry no `cites` list"),
            "{listed}"
        );
        assert!(listed.contains("End of the list"), "{listed}");

        let wiki_only = tool_text(
            &handle_page_list(&transport, None, &serde_json::json!({ "namespace": "wiki:page:" }))
                .await
                .unwrap(),
        );
        assert_eq!(wiki_only, "No pages found");
        let docs_only = tool_text(
            &handle_page_list(
                &transport,
                None,
                &serde_json::json!({ "namespace": "ingest:doc:docs:" }),
            )
            .await
            .unwrap(),
        );
        assert!(docs_only.starts_with("[ingest:doc:docs:guide.md]"), "{docs_only}");
        let err = handle_page_list(&transport, None, &serde_json::json!({ "namespace": "ingest:doc:docs" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("must end in `:` or `/`"), "{}", err.message);

        let page = tool_text(
            &handle_page_get(
                &transport,
                None,
                &serde_json::json!({ "target": "ingest:doc:docs:guide.md" }),
            )
            .await
            .unwrap(),
        );
        assert!(page.starts_with("Page ingest:doc:docs:guide.md: The Guide"), "{page}");
        assert!(page.contains("chosen by priority"), "{page}");
        assert!(page.contains("--- section `intro` ---"), "{page}");
        assert!(page.contains("Heading path: [\"Guide\"]"), "{page}");
        assert!(page.contains("Intro text.") && page.contains("Usage text."), "{page}");
        assert!(page.find("Intro text.").unwrap() < page.find("Usage text.").unwrap());

        let section = tool_text(
            &handle_page_get(
                &transport,
                None,
                &serde_json::json!({ "target": "ingest:doc:docs:guide.md", "anchor": "usage" }),
            )
            .await
            .unwrap(),
        );
        assert!(
            section.contains("Usage text.") && !section.contains("Intro text."),
            "{section}"
        );
        assert!(section.contains("Returned: 1"), "{section}");

        let err = handle_page_get(&transport, None, &serde_json::json!({ "target": "notes:plain" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("neither a page key"), "{}", err.message);
        let err = handle_page_get(
            &transport,
            None,
            &serde_json::json!({ "target": "ingest:doc:docs:nope.md" }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("page not found"), "{}", err.message);
        let err = handle_page_list(&transport, None, &serde_json::json!({ "layer": "nowhere" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("nowhere"), "{}", err.message);
    }

    /// The value on the `Version:` line of a tool reply.
    fn version_in(text: &str) -> String {
        text.lines()
            .find_map(|line| line.strip_prefix("Version: "))
            .unwrap_or_else(|| panic!("no Version line in {text}"))
            .to_owned()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn page_tools_write_edit_and_delete_a_page_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        // Delete always needs a token, and a registry with one asks every data-plane call for it.
        let token = seed_token(dir.path(), "agent@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), Some(token));
        let notes = "# Notes\n\nIntro text.\n\n## Setup\n\nSetup text.\n";

        // A first put expects the page absent, and writes the caller's own layer.
        let put = tool_text(
            &handle_page_put(
                &transport,
                None,
                &serde_json::json!({ "slug": "notes", "markdown": notes, "expected_version": "absent" }),
            )
            .await
            .unwrap(),
        );
        assert!(
            put.starts_with("Wrote page wiki:page:notes to layer agent@test."),
            "{put}"
        );
        assert!(
            put.contains("Sections: 2 created, 0 updated, 0 unchanged, 0 retired"),
            "{put}"
        );
        assert!(put.contains("chooses layer agent@test, the layer you wrote"), "{put}");
        assert!(put.contains("[your writable layer]"), "{put}");
        let v1 = version_in(&put);
        assert!(v1.starts_with("v1:"), "{v1}");

        // The read shows the same version, in the holder list and on its own line.
        let page = tool_text(
            &handle_page_get(&transport, None, &serde_json::json!({ "target": "wiki:page:notes" }))
                .await
                .unwrap(),
        );
        assert_eq!(version_in(&page), v1, "{page}");
        assert!(
            page.contains(&format!(
                "Held by: agent@test (2 sections, version {v1}) [your writable layer]"
            )),
            "{page}"
        );
        assert!(!page.contains("Frontmatter"), "{page}");

        // A stale version is refused with the current one. A missing version is refused before any request.
        let edited = "---\ntitle: Notes\n---\n# Notes\n\nIntro, edited.\n";
        let err = handle_page_put(
            &transport,
            None,
            &serde_json::json!({ "slug": "notes", "markdown": edited, "expected_version": "v1:stale" }),
        )
        .await
        .unwrap_err();
        assert!(
            err.message.contains(&v1) && err.message.contains("Read the page again"),
            "{}",
            err.message
        );
        let err = handle_page_put(
            &transport,
            None,
            &serde_json::json!({ "slug": "notes", "markdown": edited }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, -32602);
        assert!(err.message.contains("absent"), "{}", err.message);

        // The edit lands, retires the dropped section and keeps the frontmatter for the next read.
        let put = tool_text(
            &handle_page_put(
                &transport,
                None,
                &serde_json::json!({ "slug": "notes", "markdown": edited, "expected_version": v1 }),
            )
            .await
            .unwrap(),
        );
        assert!(
            put.contains("Sections: 0 created, 1 updated, 0 unchanged, 1 retired"),
            "{put}"
        );
        let v2 = version_in(&put);
        assert_ne!(v1, v2);
        let page = tool_text(
            &handle_page_get(&transport, None, &serde_json::json!({ "target": "wiki:page:notes" }))
                .await
                .unwrap(),
        );
        assert!(
            page.contains(
                "Frontmatter, as stored. Keep it at the top of the page when you put it back:\n---\ntitle: Notes\n---"
            ),
            "{page}"
        );

        // A memory tool does not change a wiki page.
        let err = handle_memory_update(
            &transport,
            None,
            &serde_json::json!({ "memory_id": "wiki:page:notes:notes", "content": "x" }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("page_put"), "{}", err.message);
        let err = handle_memory_delete(
            &transport,
            None,
            &serde_json::json!({ "memory_id": "wiki:page:notes:notes" }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("page_delete"), "{}", err.message);

        // The delete retires the page, and a repeat is reported as applied.
        let deleted = tool_text(
            &handle_page_delete(
                &transport,
                None,
                &serde_json::json!({ "slug": "notes", "expected_version": v2 }),
            )
            .await
            .unwrap(),
        );
        assert!(
            deleted.starts_with("Deleted page wiki:page:notes from layer agent@test: 1 sections retired."),
            "{deleted}"
        );
        assert!(deleted.contains("Version: absent"), "{deleted}");
        assert!(deleted.contains("No visible layer holds the page now"), "{deleted}");
        let again = tool_text(
            &handle_page_delete(
                &transport,
                None,
                &serde_json::json!({ "slug": "notes", "expected_version": v2 }),
            )
            .await
            .unwrap(),
        );
        assert!(again.contains("already deleted"), "{again}");
        let err = handle_page_get(&transport, None, &serde_json::json!({ "target": "wiki:page:notes" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("page not found"), "{}", err.message);
        let err = handle_page_delete(
            &transport,
            None,
            &serde_json::json!({ "slug": "never-written", "expected_version": "absent" }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("nothing to delete"), "{}", err.message);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn page_tools_rename_and_restore_a_page_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        let token = seed_token(dir.path(), "agent@test");
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), Some(token));
        let notes = "# Notes\n\nIntro text.\n\n## Setup\n\nSetup text.\n";
        let put = |slug: &'static str, markdown: &'static str, expected: String| {
            let transport = &transport;
            async move {
                tool_text(
                    &handle_page_put(
                        transport,
                        None,
                        &serde_json::json!({ "slug": slug, "markdown": markdown, "expected_version": expected }),
                    )
                    .await
                    .unwrap(),
                )
            }
        };

        let v1 = version_in(&put("notes", notes, "absent".to_owned()).await);

        // The rename moves the page, and the reply is about the new slug.
        let renamed = tool_text(
            &handle_page_rename(
                &transport,
                None,
                &serde_json::json!({ "old_slug": "notes", "new_slug": "field-notes", "expected_version": v1 }),
            )
            .await
            .unwrap(),
        );
        assert!(
            renamed.starts_with(
                "Renamed page wiki:page:notes to wiki:page:field-notes in layer agent@test: 2 sections moved."
            ),
            "{renamed}"
        );
        assert!(
            renamed.contains("chooses layer agent@test, the layer you wrote"),
            "{renamed}"
        );
        let v2 = version_in(&renamed);
        assert_ne!(v1, v2, "the sections moved, so the token changed");
        let page = tool_text(
            &handle_page_get(
                &transport,
                None,
                &serde_json::json!({ "target": "wiki:page:field-notes" }),
            )
            .await
            .unwrap(),
        );
        assert_eq!(version_in(&page), v2, "{page}");
        assert!(page.contains("Intro text.") && page.contains("Setup text."), "{page}");
        let err = handle_page_get(&transport, None, &serde_json::json!({ "target": "wiki:page:notes" }))
            .await
            .unwrap_err();
        assert!(err.message.contains("page not found"), "{}", err.message);

        // A repeat reports it as applied. Other refusals name what to do.
        let again = tool_text(
            &handle_page_rename(
                &transport,
                None,
                &serde_json::json!({ "old_slug": "notes", "new_slug": "field-notes", "expected_version": v1 }),
            )
            .await
            .unwrap(),
        );
        assert!(again.contains("was already renamed"), "{again}");
        assert_eq!(version_in(&again), v2);
        let err = handle_page_rename(
            &transport,
            None,
            &serde_json::json!({ "old_slug": "field-notes", "new_slug": "Not Normal", "expected_version": v2 }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("not normalized"), "{}", err.message);
        let err = handle_page_rename(
            &transport,
            None,
            &serde_json::json!({ "old_slug": "never-written", "new_slug": "x", "expected_version": "absent" }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("nothing to rename"), "{}", err.message);

        // An edit, then a restore of the renamed page's first version.
        let v3 = version_in(&put("field-notes", "# Notes\n\nIntro, edited.\n", v2.clone()).await);
        let restore = |to: String, expected: String| {
            let transport = &transport;
            async move {
                handle_page_restore(
                    transport,
                    None,
                    &serde_json::json!({ "slug": "field-notes", "to_version": to, "expected_version": expected }),
                )
                .await
            }
        };
        let restored = tool_text(&restore(v2.clone(), v3.clone()).await.unwrap());
        assert!(
            restored.starts_with("Restored page wiki:page:field-notes in layer agent@test."),
            "{restored}"
        );
        assert_eq!(version_in(&restored), v2, "the restored text makes the version it was");
        let again = tool_text(&restore(v2.clone(), v3.clone()).await.unwrap());
        assert!(again.contains("was already restored"), "{again}");
        let err = restore("v1:never-held".to_owned(), v2.clone()).await.unwrap_err();
        assert!(
            err.message.contains("no past version") && err.message.contains(&v3),
            "{}",
            err.message
        );

        // After a delete the token is `absent`, and a restore accepts it.
        handle_page_delete(
            &transport,
            None,
            &serde_json::json!({ "slug": "field-notes", "expected_version": v2 }),
        )
        .await
        .unwrap();
        let restored = tool_text(&restore(v3.clone(), "absent".to_owned()).await.unwrap());
        assert_eq!(version_in(&restored), v3, "{restored}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn page_write_tools_refuse_missing_arguments_before_any_request() {
        let transport = Transport::remote_static("http://127.0.0.1:1".to_owned(), None);
        for arguments in [
            serde_json::json!({}),
            serde_json::json!({ "slug": "notes" }),
            serde_json::json!({ "slug": "notes", "markdown": "x" }),
            serde_json::json!({ "slug": 5, "markdown": "x", "expected_version": "absent" }),
        ] {
            let err = handle_page_put(&transport, None, &arguments).await.unwrap_err();
            assert_eq!(err.code, -32602, "{arguments}");
        }
        for arguments in [
            serde_json::json!({}),
            serde_json::json!({ "slug": "notes" }),
            serde_json::json!({ "expected_version": "absent" }),
        ] {
            let err = handle_page_delete(&transport, None, &arguments).await.unwrap_err();
            assert_eq!(err.code, -32602, "{arguments}");
        }
        for arguments in [
            serde_json::json!({}),
            serde_json::json!({ "old_slug": "a" }),
            serde_json::json!({ "old_slug": "a", "new_slug": "b" }),
            serde_json::json!({ "new_slug": "b", "expected_version": "absent" }),
        ] {
            let err = handle_page_rename(&transport, None, &arguments).await.unwrap_err();
            assert_eq!(err.code, -32602, "{arguments}");
        }
        for arguments in [
            serde_json::json!({}),
            serde_json::json!({ "slug": "a" }),
            serde_json::json!({ "slug": "a", "to_version": "v1:a" }),
            serde_json::json!({ "slug": "a", "expected_version": "absent" }),
        ] {
            let err = handle_page_restore(&transport, None, &arguments).await.unwrap_err();
            assert_eq!(err.code, -32602, "{arguments}");
        }
        for arguments in [
            serde_json::json!({}),
            serde_json::json!({ "slug": "a" }),
            serde_json::json!({ "slug": "a", "to_layer": "shared" }),
            serde_json::json!({ "slug": "a", "to_layer": "shared", "expected_version": "absent" }),
            serde_json::json!({ "slug": "a", "expected_version": "absent", "expected_source_version": "v1:a" }),
            serde_json::json!({
                "slug": "a", "to_layer": "", "expected_version": "absent", "expected_source_version": "v1:a"
            }),
            serde_json::json!({
                "slug": "a", "to_layer": "shared", "from_layer": 5,
                "expected_version": "absent", "expected_source_version": "v1:a"
            }),
        ] {
            let err = handle_page_publish(&transport, None, &arguments).await.unwrap_err();
            assert_eq!(err.code, -32602, "{arguments}");
        }
        // A layer argument that is not a layer ID is refused before any request.
        for tool in ["delete", "rename", "restore"] {
            let arguments = serde_json::json!({
                "slug": "a", "old_slug": "a", "new_slug": "b", "to_version": "v1:a",
                "expected_version": "absent", "layer": ""
            });
            let err = match tool {
                "delete" => handle_page_delete(&transport, None, &arguments).await,
                "rename" => handle_page_rename(&transport, None, &arguments).await,
                _ => handle_page_restore(&transport, None, &arguments).await,
            }
            .unwrap_err();
            assert_eq!(err.code, -32602, "{tool}");
        }
    }

    #[test]
    fn a_page_publish_reply_reads_like_a_put_and_names_the_layer_written() {
        let published = PagePublishResponse {
            page_key: "wiki:page:new".to_owned(),
            title: None,
            layer: elastane_core::LayerId::new("wiki").unwrap(),
            version: "v1:aaa".to_owned(),
            status: "written".to_owned(),
            sections_created: 2,
            sections_updated: 0,
            sections_unchanged: 0,
            sections_retired: 1,
            chosen_layer: Some(elastane_core::LayerId::new("wiki").unwrap()),
            chosen_by: Some("priority".to_owned()),
            holders: vec![
                holder("wiki", 2, Some("v1:aaa"), false),
                holder("alice", 2, Some("v1:aaa"), true),
            ],
            holders_error: None,
        };
        let text = format_page_publish(&published);
        assert!(
            text.starts_with("Published page wiki:page:new to layer wiki."),
            "{text}"
        );
        assert!(text.contains("Version: v1:aaa"), "{text}");
        assert!(text.contains("2 created, 0 updated, 0 unchanged, 1 retired"), "{text}");
        let mut applied = published.clone();
        applied.status = "already_applied".to_owned();
        assert!(format_page_publish(&applied).contains("was already published to layer wiki"));
        let mut unchanged = published;
        unchanged.status = "unchanged".to_owned();
        assert!(format_page_publish(&unchanged).contains("already held this text"));
    }

    #[test]
    fn a_page_rename_reply_names_the_new_page_and_a_restore_reply_reads_like_a_put() {
        let renamed = PageRenameResponse {
            page_key: "wiki:page:new".to_owned(),
            old_page_key: "wiki:page:old".to_owned(),
            title: Some("New".to_owned()),
            layer: elastane_core::LayerId::new("alice").unwrap(),
            version: "v1:aaa".to_owned(),
            status: "renamed".to_owned(),
            sections_moved: 3,
            chosen_layer: Some(elastane_core::LayerId::new("shared").unwrap()),
            chosen_by: Some("priority".to_owned()),
            holders: vec![
                holder("shared", 1, Some("v1:bbb"), false),
                holder("alice", 3, Some("v1:aaa"), true),
            ],
            holders_error: None,
        };
        let text = format_page_rename(&renamed);
        assert!(
            text.starts_with(
                "Renamed page wiki:page:old to wiki:page:new in layer alice: 3 sections moved. The old sections are retired."
            ),
            "{text}"
        );
        assert!(text.contains("Version: v1:aaa"), "{text}");
        assert!(text.contains("chooses layer shared (chosen by priority)"), "{text}");
        let mut applied = renamed;
        applied.status = "already_applied".to_owned();
        assert!(format_page_rename(&applied).contains("was already renamed to wiki:page:new"));

        let restored = PageRestoreResponse {
            page_key: "wiki:page:new".to_owned(),
            title: None,
            layer: elastane_core::LayerId::new("alice").unwrap(),
            version: "v1:ccc".to_owned(),
            status: "written".to_owned(),
            sections_created: 1,
            sections_updated: 1,
            sections_unchanged: 0,
            sections_retired: 2,
            chosen_layer: Some(elastane_core::LayerId::new("alice").unwrap()),
            chosen_by: Some("priority".to_owned()),
            holders: vec![holder("alice", 2, Some("v1:ccc"), true)],
            holders_error: None,
        };
        let text = format_page_restore(&restored);
        assert!(
            text.starts_with("Restored page wiki:page:new in layer alice."),
            "{text}"
        );
        assert!(
            text.contains("Sections: 1 created, 1 updated, 0 unchanged, 2 retired"),
            "{text}"
        );
        let mut unchanged = restored;
        unchanged.status = "unchanged".to_owned();
        assert!(format_page_restore(&unchanged).contains("already held that version"));
    }

    #[test]
    fn a_page_write_reply_says_where_a_read_goes_when_another_layer_hides_the_draft() {
        let response = PagePutResponse {
            page_key: "wiki:page:notes".to_owned(),
            title: Some("Notes".to_owned()),
            layer: elastane_core::LayerId::new("alice").unwrap(),
            version: "v1:aaa".to_owned(),
            status: "written".to_owned(),
            sections_created: 2,
            sections_updated: 0,
            sections_unchanged: 0,
            sections_retired: 0,
            chosen_layer: Some(elastane_core::LayerId::new("shared").unwrap()),
            chosen_by: Some("priority".to_owned()),
            holders: vec![
                holder("shared", 3, Some("v1:bbb"), false),
                holder("alice", 2, Some("v1:aaa"), true),
            ],
            holders_error: None,
        };
        let text = format_page_put(&response);
        assert!(
            text.contains("A read of the page chooses layer shared (chosen by priority), not the layer you wrote"),
            "{text}"
        );
        assert!(text.contains("page_get and `layer` set to alice"), "{text}");
        assert!(
            text.contains(
                "Held by: shared (3 sections, version v1:bbb), alice (2 sections, version v1:aaa) [your writable layer]"
            ),
            "{text}"
        );

        let mut applied = response.clone();
        applied.status = "already_applied".to_owned();
        assert!(format_page_put(&applied).contains("was already at this version in layer alice. Nothing was written."));
        let mut unchanged = response.clone();
        unchanged.status = "unchanged".to_owned();
        assert!(format_page_put(&unchanged).contains("already held this text"));

        // A write that landed but whose holders could not be read still reports the version, and says so.
        let mut unread = response;
        unread.chosen_layer = None;
        unread.chosen_by = None;
        unread.holders = Vec::new();
        unread.holders_error = Some("the write landed, but the layers could not be read: boom".to_owned());
        let text = format_page_put(&unread);
        assert!(text.contains("Wrote page wiki:page:notes to layer alice."), "{text}");
        assert!(text.contains("Version: v1:aaa"), "{text}");
        assert!(text.contains("boom"), "{text}");
        assert!(!text.contains("No visible layer holds the page"), "{text}");
    }

    #[test]
    fn a_page_delete_reply_names_the_layers_that_still_hold_the_page() {
        let response = PageDeleteResponse {
            page_key: "wiki:page:notes".to_owned(),
            layer: elastane_core::LayerId::new("alice").unwrap(),
            version: "absent".to_owned(),
            status: "deleted".to_owned(),
            sections_retired: 2,
            chosen_layer: Some(elastane_core::LayerId::new("shared").unwrap()),
            chosen_by: Some("priority".to_owned()),
            holders: vec![holder("shared", 3, Some("v1:bbb"), false)],
            holders_error: None,
        };
        let text = format_page_delete(&response);
        assert!(
            text.starts_with("Deleted page wiki:page:notes from layer alice: 2 sections retired."),
            "{text}"
        );
        assert!(text.contains("chooses layer shared (chosen by priority)"), "{text}");
        assert!(text.contains("Layer alice no longer holds the page."), "{text}");
        assert!(!text.contains("Read your own copy"), "{text}");
        assert!(text.contains("Held by: shared (3 sections, version v1:bbb)"), "{text}");
    }

    #[test]
    fn a_layer_wide_reply_counts_the_pages_it_left_alone() {
        assert_eq!(excluded_note(&std::collections::BTreeMap::new()), "");
        let note = excluded_note(&std::collections::BTreeMap::from([("wiki:page:".to_owned(), 3)]));
        assert!(note.contains("3 under `wiki:page:`"), "{note}");
        assert!(note.contains("page_delete"), "{note}");
    }

    #[test]
    fn a_summarize_reply_counts_the_decreed_memories_and_names_the_way_to_summarize_them() {
        assert_eq!(decreed_note(0), "");
        let note = decreed_note(2);
        assert!(note.contains("Left live"), "{note}");
        assert!(note.contains(": 2."), "{note}");
        assert!(note.contains("cannot read"), "{note}");
        assert!(note.contains("elastane memory clear-decree"), "{note}");
    }

    #[test]
    fn a_layer_wide_reply_names_the_owning_path_of_each_prefix_it_left_alone() {
        let note = excluded_note(&std::collections::BTreeMap::from([
            ("ingest:doc:".to_owned(), 2),
            ("ingest:commit:".to_owned(), 1),
            ("page:".to_owned(), 4),
            ("wiki:page:".to_owned(), 3),
        ]));

        assert!(note.contains("2 under `ingest:doc:`"), "{note}");
        assert!(note.contains("elastane retire page"), "{note}");
        assert!(note.contains("1 under `ingest:commit:`"), "{note}");
        assert!(note.contains("elastane retire ids"), "{note}");
        assert!(note.contains("4 under `page:`"), "{note}");
        assert!(note.contains("nothing writes"), "{note}");
        assert!(
            note.contains("3 under `wiki:page:`") && note.contains("page_put"),
            "{note}"
        );
    }

    #[test]
    fn a_stats_reply_lists_each_layers_namespaces_and_the_timeline_size() {
        let stats = MemoryStatsResponse {
            fenced_layers: Vec::new(),
            total_memories: 4,
            per_layer: vec![elastane_protocol::LayerStatsDto {
                pending_page_audit: 0,
                layer_id: elastane_core::LayerId::new("alice").unwrap(),
                count: 4,
                retired: 7,
                namespaces: vec![elastane_protocol::NamespaceStatsDto {
                    namespace: "wiki:page:".to_owned(),
                    live: 3,
                    retired: 7,
                }],
            }],
            timeline_bytes: Some(2048),
        };
        assert_eq!(
            layer_stats_lines(&stats),
            vec![
                "  alice: 4 live, 7 retired".to_owned(),
                "    wiki:page:: 3 live, 7 retired".to_owned(),
                "Timeline database: 2048 bytes".to_owned(),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn page_tools_refuse_bad_arguments_before_any_request() {
        let transport = Transport::remote_static("http://127.0.0.1:1".to_owned(), None);
        let err = handle_page_get(&transport, None, &serde_json::json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        let err = handle_page_get(&transport, None, &serde_json::json!({ "target": 5 }))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        let err = handle_page_list(&transport, None, &serde_json::json!({ "limit": "ten" }))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
        let err = handle_page_list(&transport, None, &serde_json::json!({ "after": 3 }))
            .await
            .unwrap_err();
        assert_eq!(err.code, -32602);
    }

    fn page_section_dto(anchor: &str) -> PageSectionDto {
        PageSectionDto {
            anchor: anchor.to_owned(),
            heading_path: vec!["A".to_owned(), "B".to_owned()],
            text: "section text".to_owned(),
            order_unknown: false,
            probably_stale: false,
            unstripped: Vec::new(),
            non_contiguous: false,
            heading_path_ambiguous: false,
            citations: Vec::new(),
            chunks: vec![elastane_protocol::PageChunkDto {
                canonical_id: format!("ingest:doc:wiki:1:{anchor}"),
                index_known: true,
            }],
        }
    }

    fn holder(layer: &str, live_sections: usize, version: Option<&str>, writable: bool) -> PageHolderDto {
        PageHolderDto {
            layer: elastane_core::LayerId::new(layer).unwrap(),
            live_sections,
            version: version.map(str::to_owned),
            writable,
        }
    }

    fn page_get_response(sections: Vec<PageSectionDto>) -> PageGetResponse {
        PageGetResponse {
            page_key: "ingest:doc:wiki:1".to_owned(),
            title: None,
            source_url: None,
            chosen_layer: elastane_core::LayerId::new("alice").unwrap(),
            chosen_by: "decree".to_owned(),
            holders: vec![holder("alice", 2, None, false), holder("shared", 5, None, false)],
            version: None,
            page_frontmatter: None,
            section_count: sections.len(),
            sections,
            probably_stale_count: 1,
            sections_without_cites: 0,
            hidden_decrees: vec![elastane_protocol::PageHiddenDecreeDto {
                layer: elastane_core::LayerId::new("shared").unwrap(),
                strength: "binding".to_owned(),
                canonical_id: "ingest:doc:wiki:1:rules".to_owned(),
            }],
            unparseable_ids: 4,
        }
    }

    #[test]
    fn a_page_shows_its_layer_holders_hidden_decrees_and_counts() {
        let text = format_page_get(&page_get_response(vec![page_section_dto("intro")]));
        assert!(text.starts_with("Page ingest:doc:wiki:1\n"), "{text}");
        assert!(text.contains("Read from layer alice (chosen by decree)"), "{text}");
        assert!(
            text.contains("Held by: alice (2 sections), shared (5 sections)"),
            "{text}"
        );
        assert!(text.contains("Sections: 1 live, 1 probably stale"), "{text}");
        assert!(text.contains("4 ingested IDs form no page"), "{text}");
        assert!(
            text.contains("Hidden decree: ingest:doc:wiki:1:rules in layer shared (binding)"),
            "{text}"
        );
        assert!(!text.contains("Flag"), "{text}");
    }

    #[test]
    fn a_page_shows_every_section_flag() {
        let mut section = page_section_dto("intro");
        section.order_unknown = true;
        section.probably_stale = true;
        section.unstripped = vec!["prefix_shape".to_owned()];
        section.non_contiguous = true;
        section.heading_path_ambiguous = true;
        section.chunks[0].index_known = false;
        let text = format_page_get(&page_get_response(vec![section]));
        for flag in [
            "order unknown",
            "probably stale",
            "unstripped: a chunk came back with its enrichment prefix (prefix_shape)",
            "non-contiguous",
            "heading path ambiguous",
            "ingest:doc:wiki:1:intro (position unknown)",
        ] {
            assert!(text.contains(flag), "missing {flag}: {text}");
        }
    }

    #[test]
    fn a_page_shows_how_each_citation_resolved() {
        let cite = |status: &str| elastane_protocol::PageCitationDto {
            kind: "cite".to_owned(),
            syntax: Some("md".to_owned()),
            target: Some("wiki:page:other".to_owned()),
            fragment: Some("intro".to_owned()),
            raw: "[x](elastane:wiki:page:other:intro)".to_owned(),
            redacted: false,
            status: status.to_owned(),
            match_kind: Some("exact".to_owned()),
            page: None,
            section: None,
            candidates: Vec::new(),
            layer: Some(elastane_core::LayerId::new("shared").unwrap()),
            probably_stale: false,
            successor: None,
            note: None,
        };
        let mut section = page_section_dto("intro");
        let mut resolved = cite("resolved");
        resolved.probably_stale = true;
        let mut moved = cite("retired");
        moved.successor = Some("wiki:page:other:intro-2".to_owned());
        let lost = cite("retired");
        let mut missing = cite("missing");
        missing.layer = None;
        missing.target = None;
        missing.note = Some("the address names no page and section".to_owned());
        section.citations = vec![resolved, moved, lost, missing];
        let text = format_page_get(&page_get_response(vec![section]));
        for line in [
            "Citation, wiki:page:other:intro is resolved in layer shared, probably stale\n",
            "Citation, wiki:page:other:intro is retired in layer shared, superseded by wiki:page:other:intro-2\n",
            "Citation, wiki:page:other:intro is retired in layer shared, no live successor found\n",
            "Citation, [x](elastane:wiki:page:other:intro) is missing (the address names no page and section)\n",
        ] {
            assert!(text.contains(line), "missing {line}: {text}");
        }
    }

    #[test]
    fn a_page_shows_each_link_with_its_status_and_match_kind() {
        let link = |status: &str| elastane_protocol::PageCitationDto {
            kind: "link".to_owned(),
            syntax: Some("wiki".to_owned()),
            target: Some("Setup".to_owned()),
            fragment: None,
            raw: "[[Setup]]".to_owned(),
            redacted: false,
            status: status.to_owned(),
            match_kind: None,
            page: None,
            section: None,
            candidates: Vec::new(),
            layer: None,
            probably_stale: false,
            successor: None,
            note: None,
        };
        let layer = |name: &str| elastane_core::LayerId::new(name).unwrap();
        let mut resolved = link("resolved");
        resolved.match_kind = Some("filename".to_owned());
        resolved.page = Some("ingest:doc:docs:notes/setup.md".to_owned());
        resolved.section = Some("install".to_owned());
        resolved.layer = Some(layer("shared"));
        let mut ambiguous = link("ambiguous");
        ambiguous.match_kind = Some("exact".to_owned());
        ambiguous.candidates = vec![
            elastane_protocol::PageCandidateDto {
                page_key: "ingest:doc:docs:setup.md".to_owned(),
                layers: vec![layer("shared"), layer("team")],
            },
            elastane_protocol::PageCandidateDto {
                page_key: "ingest:doc:wiki:12".to_owned(),
                layers: vec![layer("shared")],
            },
        ];
        let mut redacted = link("unchecked");
        redacted.redacted = true;
        redacted.raw = String::new();
        let mut section = page_section_dto("intro");
        section.citations = vec![resolved, ambiguous, link("missing"), redacted];
        let mut response = page_get_response(vec![section]);
        response.sections_without_cites = 3;
        let text = format_page_get(&response);
        for line in [
            "Link, [[Setup]] is resolved for page ingest:doc:docs:notes/setup.md, section install, matched by filename in layer shared\n",
            "Link, [[Setup]] is ambiguous, matched by exact: ingest:doc:docs:setup.md (held by shared, team); ingest:doc:wiki:12 (held by shared)\n",
            "Link, [[Setup]] is missing\n",
            "Link, a redacted entry is unchecked",
            "3 returned sections carry no `cites` list",
        ] {
            assert!(text.contains(line), "missing {line}: {text}");
        }
    }

    #[test]
    fn a_page_listing_shows_the_cursor_or_the_end() {
        let row = |key: &str| elastane_protocol::PageSummaryDto {
            page_key: key.to_owned(),
            title: Some("T".to_owned()),
            source_url: None,
            chosen_layer: elastane_core::LayerId::new("alice").unwrap(),
            chosen_by: "priority".to_owned(),
            holders: vec![holder("alice", 3, None, false)],
            version: None,
            section_count: 3,
            probably_stale_count: 1,
            hidden_decree_count: 2,
            summary: Some("What it covers.".to_owned()),
            summary_source: "first_paragraph".to_owned(),
            sections_without_cites: 2,
        };
        let more = format_page_list(&PageListResponse {
            pages: vec![row("ingest:doc:wiki:1")],
            next_after: Some("ingest:doc:wiki:1".to_owned()),
            unparseable_ids: 2,
            undecidable: Vec::new(),
        });
        assert!(more.starts_with("[ingest:doc:wiki:1] T - What it covers.\n"), "{more}");
        assert!(
            more.contains("2 sections on these pages carry no `cites` list"),
            "{more}"
        );
        assert!(more.contains("More pages. Pass `after`: ingest:doc:wiki:1"), "{more}");
        assert!(more.contains("2 ingested IDs form no page"), "{more}");
        let last = format_page_list(&PageListResponse {
            pages: vec![row("ingest:doc:wiki:1")],
            next_after: None,
            unparseable_ids: 0,
            undecidable: Vec::new(),
        });
        assert!(
            last.contains("End of the list") && !last.contains("More pages"),
            "{last}"
        );
        let none = format_page_list(&PageListResponse {
            pages: Vec::new(),
            next_after: None,
            unparseable_ids: 0,
            undecidable: Vec::new(),
        });
        assert_eq!(none, "No pages found");
        // A page that cannot be read is named, even when it is the only one.
        let bad = format_page_list(&PageListResponse {
            pages: Vec::new(),
            next_after: None,
            unparseable_ids: 0,
            undecidable: vec![elastane_protocol::PageUndecidableDto {
                page_key: "ingest:doc:wiki:2".to_owned(),
                reason: "bad decree".to_owned(),
            }],
        });
        assert!(
            bad.contains("Not listed, cannot be read: ingest:doc:wiki:2 (bad decree)"),
            "{bad}"
        );
    }

    #[test]
    fn page_tool_schemas_declare_their_arguments() {
        let get = page_get_tool_definition();
        assert_eq!(get["inputSchema"]["required"], serde_json::json!(["target"]));
        for name in ["target", "anchor", "layer"] {
            assert!(get["inputSchema"]["properties"][name].is_object(), "{name}");
        }
        let list = page_list_tool_definition();
        for name in ["layer", "after", "limit", "namespace"] {
            assert!(list["inputSchema"]["properties"][name].is_object(), "{name}");
        }
        let put = page_put_tool_definition();
        assert_eq!(
            put["inputSchema"]["required"],
            serde_json::json!(["slug", "markdown", "expected_version"])
        );
        let delete = page_delete_tool_definition();
        assert_eq!(
            delete["inputSchema"]["required"],
            serde_json::json!(["slug", "expected_version"])
        );
        let rename = page_rename_tool_definition();
        assert_eq!(
            rename["inputSchema"]["required"],
            serde_json::json!(["old_slug", "new_slug", "expected_version"])
        );
        let restore = page_restore_tool_definition();
        assert_eq!(
            restore["inputSchema"]["required"],
            serde_json::json!(["slug", "to_version", "expected_version"])
        );
        let publish = page_publish_tool_definition();
        assert_eq!(
            publish["inputSchema"]["required"],
            serde_json::json!(["slug", "to_layer", "expected_version", "expected_source_version"])
        );
        // The delete, rename and restore tools take an optional layer. No page write tool takes an actor, and a put
        // takes no layer.
        for definition in [&delete, &rename, &restore] {
            let properties = definition["inputSchema"]["properties"].as_object().unwrap();
            assert!(properties.contains_key("layer"), "{definition}");
            let required = definition["inputSchema"]["required"].as_array().unwrap();
            assert!(!required.iter().any(|name| name == "layer"), "{definition}");
        }
        for definition in [&put, &delete, &rename, &restore, &publish] {
            let properties = definition["inputSchema"]["properties"].as_object().unwrap();
            assert!(!properties.contains_key("actor"), "{definition}");
        }
        assert!(
            !put["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("layer")
        );
        for name in ["to_layer", "from_layer"] {
            assert!(publish["inputSchema"]["properties"][name].is_object(), "{name}");
        }
    }

    #[test]
    fn the_page_publish_text_names_the_grant_and_the_operator() {
        let publish = page_publish_tool_definition().to_string();
        assert!(publish.contains("page_publish"), "{publish}");
        assert!(publish.contains("policy grant"), "{publish}");
        assert!(publish.contains("operator"), "{publish}");
        assert!(publish.contains("expected_source_version"), "{publish}");
        assert!(publish.contains("never creates"), "{publish}");
        for tool in [
            page_delete_tool_definition(),
            page_rename_tool_definition(),
            page_restore_tool_definition(),
        ] {
            let text = tool.to_string();
            assert!(text.contains("page_publish"), "{text}");
        }
    }

    #[test]
    fn the_page_tool_text_names_the_config_resource_and_the_first_write_version() {
        let get = page_get_tool_definition().to_string();
        let list = page_list_tool_definition().to_string();
        let put = page_put_tool_definition().to_string();
        let delete = page_delete_tool_definition().to_string();
        for (name, text) in [("page_get", &get), ("page_list", &list), ("page_put", &put)] {
            assert!(
                text.contains("`Writable layer:`") && text.contains("memory://config"),
                "{name} must point to the writable layer line of the config resource"
            );
        }
        assert!(put.contains("expected_version: \\\"absent\\\""), "{put}");
        assert!(delete.contains("expected_version"), "{delete}");
        assert!(get.contains("Version"), "{get}");
    }

    // ── hits that come from a page ──────────────────────────────────

    fn hit_with(canonical_id: Option<&str>, properties: serde_json::Value) -> RankedHitDto {
        RankedHitDto {
            canonical_id: canonical_id.map(str::to_owned),
            node_id: 1,
            score: 0.5,
            label: "Memory".to_owned(),
            properties: serde_json::from_value(properties).unwrap(),
            source_layer: elastane_core::LayerId::new("alice").unwrap(),
            source_priority: 1,
            explain: None,
            certification: None,
        }
    }

    #[test]
    fn a_hit_from_a_page_shows_the_page_key_the_anchor_and_the_title() {
        let hit = hit_with(
            Some("ingest:doc:wiki:123:setup#0a1b2c3d"),
            serde_json::json!({ "body": "install it", "title": "Setup Guide" }),
        );
        let text = format_hit(&hit);
        assert!(
            text.starts_with("[ingest:doc:wiki:123:setup#0a1b2c3d] (score: 0.500"),
            "{text}"
        );
        assert!(text.contains("page: ingest:doc:wiki:123, section: setup"), "{text}");
        assert!(text.contains("\n  title: Setup Guide"), "{text}");
        assert!(text.contains("(read the page with page_get)"), "{text}");
        assert!(text.ends_with("title: Setup Guide"), "{text}");

        // Tagged property values read the same way.
        let tagged = hit_with(
            Some("ingest:doc:docs:guide.md:intro"),
            serde_json::json!({ "body": { "String": "x" }, "title": { "String": "Guide" } }),
        );
        let text = format_hit(&tagged);
        assert!(
            text.contains(
                "page: ingest:doc:docs:guide.md, section: intro (read the page with page_get)\n  title: Guide"
            ),
            "{text}"
        );

        // A title that ends in a period stays apart from the hint.
        let dotted = hit_with(
            Some("ingest:doc:docs:guide.md:intro"),
            serde_json::json!({ "body": "x", "title": "Setup v1." }),
        );
        let text = format_hit(&dotted);
        assert!(text.ends_with("\n  title: Setup v1."), "{text}");

        // No title property, no title shown.
        let untitled = hit_with(Some("ingest:doc:wiki:123:setup"), serde_json::json!({ "body": "x" }));
        let text = format_hit(&untitled);
        assert!(
            text.contains("page: ingest:doc:wiki:123, section: setup (read the page with page_get)"),
            "{text}"
        );
        assert!(!text.contains("title:"), "{text}");
    }

    #[test]
    fn a_hit_that_forms_no_page_shows_no_page_line() {
        for id in [
            Some("notes:mcp:one"),
            Some("ingest:commit:repo:abc123"),
            Some("ingest:doc:only-one-segment"),
            Some("fact:shared:0123"),
            None,
        ] {
            // A stored page-like property never makes a page. Only the ID does.
            let hit = hit_with(
                id,
                serde_json::json!({ "body": "x", "title": "T", "source_system": "wiki", "source_page_id": "123" }),
            );
            let text = format_hit(&hit);
            assert!(!text.contains("page:") && !text.contains('\n'), "{id:?}: {text}");
        }
    }

    #[test]
    fn filter_arguments_pass_through_with_fully_qualified_keys() {
        assert!(filter_argument(&serde_json::json!({})).unwrap().is_none());
        assert!(
            filter_argument(&serde_json::json!({ "filter": null }))
                .unwrap()
                .is_none()
        );
        let filter = filter_argument(&serde_json::json!({ "filter": { "meta.priority": 5, "meta.tag": ["a"] } }))
            .unwrap()
            .unwrap();
        // The keys are not mapped: a filter names the key a read returns.
        assert_eq!(filter["meta.priority"], serde_json::json!(5));
        assert_eq!(filter["meta.tag"], serde_json::json!(["a"]));
        let err = filter_argument(&serde_json::json!({ "filter": "meta.priority=5" })).unwrap_err();
        assert_eq!(err.code, -32602);
    }

    #[test]
    fn search_and_list_tools_advertise_the_filter() {
        for tool in [memory_search_tool_definition(), memory_list_tool_definition()] {
            let filter = &tool["inputSchema"]["properties"]["filter"];
            assert_eq!(filter["type"], "object");
            let text = filter["description"].as_str().unwrap();
            assert!(text.contains("meta.priority"), "{text}");
            assert!(text.contains("frontmatter.author"), "{text}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn list_and_search_tools_filter_on_the_meta_keys_a_read_returns() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), None);

        handle_memory_add_batch(
            &transport,
            None,
            &serde_json::json!({ "items": [
                { "content": "heron one", "canonical_id": "notes:f:one", "metadata": { "priority": 5, "tag": "red" } },
                { "content": "heron two", "canonical_id": "notes:f:two", "metadata": { "priority": 7, "tag": "blue" } },
                { "content": "heron three", "canonical_id": "notes:f:three", "metadata": { "priority": 5, "tag": "blue" } },
            ]}),
        )
        .await
        .unwrap();

        let listed = |filter: serde_json::Value| {
            let transport = &transport;
            async move {
                let result = handle_memory_list(transport, None, &serde_json::json!({ "filter": filter }))
                    .await
                    .unwrap();
                let mut ids: Vec<String> = result["content"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|c| c["text"].as_str())
                    .filter(|t| t.starts_with('['))
                    .filter_map(|t| t.split(']').next())
                    .map(|t| t.trim_start_matches('[').to_owned())
                    .collect();
                ids.sort();
                ids
            }
        };
        assert_eq!(
            listed(serde_json::json!({ "meta.priority": 5 })).await,
            vec!["notes:f:one", "notes:f:three"]
        );
        assert_eq!(
            listed(serde_json::json!({ "meta.priority": 5, "meta.tag": "blue" })).await,
            vec!["notes:f:three"]
        );
        // The bare key an agent wrote is not a stored key, so it matches nothing.
        assert!(listed(serde_json::json!({ "priority": 5 })).await.is_empty());

        let searched = handle_memory_search(
            &transport,
            None,
            &serde_json::json!({ "query": "heron", "filter": { "meta.tag": ["blue"] } }),
        )
        .await
        .unwrap();
        let text: String = searched["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["text"].as_str())
            .collect();
        assert!(text.contains("notes:f:two") && text.contains("notes:f:three"), "{text}");
        assert!(!text.contains("notes:f:one"), "{text}");

        // A value the server cannot match is its loud 400, naming the key.
        let err = handle_memory_list(
            &transport,
            None,
            &serde_json::json!({ "filter": { "meta.priority": { "$gt": 1 } } }),
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("meta.priority"), "{}", err.message);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn batch_tool_replaces_by_id_and_is_the_way_to_drop_unrestated_keys() {
        let dir = tempfile::tempdir().unwrap();
        crate::transport::ensure_database_exists(dir.path()).unwrap();
        let server = spawn_server_with_setup(dir.path().to_path_buf(), |_| {});
        let transport = Transport::remote_static(server.base_url.clone(), None);

        let first = handle_memory_add_batch(
            &transport,
            None,
            &serde_json::json!({ "items": [
                { "content": "v1", "canonical_id": "notes:batch:one", "metadata": { "keep": "me", "drop": "me" } },
                { "content": "anon" },
            ]}),
        )
        .await
        .unwrap();
        assert!(tool_text(&first).contains("Stored 2 memories"), "{first}");
        assert!(tool_text(&first).contains("notes:batch:one"), "{first}");

        // The same ID again replaces the memory and drops the key it omits.
        handle_memory_add_batch(
            &transport,
            None,
            &serde_json::json!({ "items": [
                { "content": "v2", "canonical_id": "notes:batch:one", "metadata": { "keep": "me" } },
            ]}),
        )
        .await
        .unwrap();
        let text = tool_text(
            &handle_memory_extract(&transport, None, &serde_json::json!({ "memory_id": "notes:batch:one" }))
                .await
                .unwrap(),
        );
        assert!(text.contains("v2"), "{text}");
        assert!(text.contains("meta.keep"), "{text}");
        assert!(!text.contains("meta.drop"), "{text}");
    }
}
