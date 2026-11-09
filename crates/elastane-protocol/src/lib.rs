use std::collections::{BTreeMap, BTreeSet, HashMap};

use elastane_core::{
    ActivationContext, CrossLayerFusionExplain, DiversityPolicy, ExpansionExplain, ExpansionRequest, HitClassification,
    HitExplain, ImportMetadata, LayerId, MetadataFilter, OidcAttributeClaimRecord, OidcIssuerRecord,
    OidcJtiRevocationRecord, OidcPrincipalTypeRuleRecord, PathLanguageContext, PerLayerFusion, PerLayerFusionExplain,
    ProjectActivationConfig, RankedHit, RankingPolicy, SearchRequest, Subgraph, SubgraphEdge, SyncCursor, TextQuery,
    VectorQuery,
};
use elastane_timeline::ChangelogEntry;
use serde::{Deserialize, Serialize};

/// Full-sync listing extensions are opt-in so legacy response shapes stay unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncListRequest {
    pub layer_id: LayerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<elastane_core::SyncProvenanceFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_candidates: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub database_id: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncListResponse {
    pub canonical_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<BTreeMap<String, i64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncTimelineRequest {
    pub layer_id: LayerId,
    #[serde(default)]
    pub after_entry_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_entry_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseCursorLookupRequest {
    pub key: elastane_core::SyncKey,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatabaseCursorResponse {
    pub cursor: Option<elastane_core::DatabaseSyncCursor>,
    pub watermark: Option<elastane_core::SyncCheckpoint>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseCursorUpsertRequest {
    pub cursor: elastane_core::DatabaseSyncCursor,
    pub reset_watermark: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncInsertEdgeRequest {
    pub layer_id: LayerId,
    pub canonical_id: String,
    pub sync_stamp: elastane_core::SyncProvenanceFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<elastane_core::SyncEdgeCompletion>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncImportRequest {
    pub layer_id: LayerId,
    pub subgraph: Subgraph,
    pub metadata: ImportMetadata,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub copy_incoming_edges: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRemoveRequest {
    pub layer_id: LayerId,
    pub canonical_id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_delete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerRequest {
    pub layer_id: LayerId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerNodeRequest {
    pub layer_id: LayerId,
    pub canonical_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerTimelineAfterRequest {
    pub layer_id: LayerId,
    pub after_entry_id: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerImportRequest {
    pub layer_id: LayerId,
    pub subgraph: Subgraph,
    pub metadata: ImportMetadata,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InsertEdgeRequest {
    pub layer_id: LayerId,
    pub canonical_id: String,
    pub edge: SubgraphEdge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerExistsResponse {
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalIdsResponse {
    pub canonical_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OptionalSubgraphResponse {
    pub subgraph: Option<Subgraph>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestEntryResponse {
    pub latest_entry_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineEntriesResponse {
    pub entries: Vec<ChangelogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedNodeResponse {
    pub removed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncCursorLookupRequest {
    pub source_instance: String,
    pub source_layer: LayerId,
    pub target_instance: String,
    pub target_layer: LayerId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursorResponse {
    pub cursor: Option<SyncCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalizeRequest {
    pub canonical_id: String,
    pub source_layer_id: LayerId,
    pub target_layer_id: LayerId,
    pub actor: String,
    pub text_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalizeResponse {
    pub canonical_id: String,
    pub edges_imported: usize,
    pub dropped_edges: Vec<(String, String)>,
    /// Whether the internalize dropped or replaced a carried commit `_coord_source`: 1 for a commit that did, 0 for any
    /// copy that did not. A server built before the field omits it, and a client then shows the count as not reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discarded_commit_sources: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckResponse {
    pub ok: bool,
}

/// The reply to `/sync/import-subgraph`.
///
/// The count is optional because a server built before commits carried a source key sends only `ok`. A client reads
/// that reply as a successful import whose count was not reported, which is not the same as zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncImportResponse {
    pub ok: bool,
    /// Commit copies whose carried `_coord_source` the import did not keep, because it was dropped or replaced by the
    /// value the copy's own properties derive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discarded_commit_sources: Option<usize>,
}

// ---------------------------------------------------------------------------
// Memory add / extract protocol DTOs
// ---------------------------------------------------------------------------

/// The revision of the write contract this build speaks.
///
/// Clients send it as `write_revision`. An old server rejects the unknown field, so a client that
/// expects merge-on-update fails loudly instead of getting a silent overwrite. A server accepts a
/// request without it and refuses one that names a higher revision than this.
pub const WRITE_REVISION: u32 = 1;

/// Single-item ingest request.
///
/// The server refuses metadata keys it writes itself. That covers every key starting with `_` or
/// `secret_scan_`, and bare keys such as `body`, `created_at` and `retired_at`. Only add-batch
/// accepts a metadata `canonical_id`, and only with an `ingest:` prefix.
///
/// `canonical_id` names the new memory. The server refuses reserved prefixes, and refuses the field
/// together with `infer` or a metadata `canonical_id`. A batch item may carry `canonical_id` too. It
/// may not carry `write_revision`, which belongs to the batch request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryAddRequest {
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, serde_json::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub infer: Option<bool>,
    /// When set, authors the fact as a decree by stamping `_decree_strength`.
    /// Value is `"advisory"` or `"binding"`; the server validates it and rejects
    /// an unknown strength. Not combinable with `infer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decree_strength: Option<String>,
    /// The write contract revision the client expects. See [`WRITE_REVISION`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_revision: Option<u32>,
    /// Where the item sits in its source. Only add-batch accepts it, and the server writes it as server keys. Omitted,
    /// never null, so a server that predates coordinates never sees the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinates: Option<SourceCoordinates>,
}

/// Where a document chunk sits in its source.
///
/// It rides outside `metadata`, which a caller may not use for server-written keys. The server checks it against the
/// item's ID and writes it to the chunk, then refreshes it in place on every send.
///
/// A doc chunk names its repo or corpus and its path within it. A connector chunk names its source system and
/// collection, its page ID, and the connector's normalized base URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCoordinates {
    /// A doc source is the first segment of its doc IDs, marker included, such as `@repo/github.com/org/web`. A
    /// connector source is `{source_system}:{source_collection}`.
    pub source: String,
    /// A doc source's path is relative to its git toplevel or its corpus root. A connector source's is the page ID.
    pub path: String,
    /// The connector's base URL, lowercased in scheme and host and without a trailing slash. Set only for a connector
    /// chunk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAddResponse {
    pub canonical_id: String,
    pub layer_id: LayerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_facts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upsert_outcome: Option<UpsertOutcome>,
    /// When `Some`, the item was rejected by secret-scan policy and not
    /// persisted. `canonical_id` is empty in this case. Only populated by
    /// the batch endpoint under `reject` policy; single-item `memory_add`
    /// surfaces a rejection through the HTTP error channel instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<MemoryAddRejection>,
}

/// Per-item rejection record carried by [`MemoryAddResponse::rejection`].
///
/// Carries the rule_id and the action that fired (currently always
/// `"rejected"`; the field exists so future policy actions —
/// e.g. quarantine — can extend without a wire-shape change). Matched bytes
/// never appear here: the optional `context` field carries the elided form
/// (matched span replaced by `[...]`) and is the only surrounding-text
/// disclosure permitted on a diagnostic surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAddRejection {
    pub rule_id: String,
    /// Index of the offending item within the batch's `items` array, when
    /// the rejection originated from a batch request. `None` for
    /// single-item rejections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_index: Option<usize>,
    /// The policy action that fired. Currently `"rejected"`.
    pub action: String,
    /// Byte offset of the matched span's first byte in the offending content.
    /// `None` when the rejection predates the offset-bearing contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    /// Elided context window: a small slice of surrounding text with the
    /// matched span replaced by `[...]`. Partial reveals are not permitted;
    /// the matched bytes never appear in this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// One-line remediation pointer. Free-form text the operator can act on
    /// (verify the source, allowlist a false positive, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryExtractRequest {
    pub canonical_id: String,
    /// Read this layer's copy. Without it, the copy in the most authoritative visible layer is
    /// read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryExtractResponse {
    pub canonical_id: String,
    pub content: String,
    pub source_layer: LayerId,
    pub properties: HashMap<String, serde_json::Value>,
    /// Every visible layer that holds the ID, most authoritative first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holder_layers: Vec<LayerId>,
    /// The caller's writable layer, when it holds a copy other than the one read. An update with no
    /// layer writes there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_layer: Option<LayerId>,
}

// ---------------------------------------------------------------------------
// Page protocol DTOs
// ---------------------------------------------------------------------------

/// A visible layer that holds a live section of a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageHolderDto {
    pub layer: LayerId,
    /// Distinct live anchors the layer holds for the page.
    pub live_sections: usize,
    /// The layer's version token for the page: the `expected_version` of a write to this layer. Only an agent-written
    /// page has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// This layer is the caller's own writable layer. A page write lands here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub writable: bool,
}

/// A decree section that the chosen version of a page hides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageHiddenDecreeDto {
    pub layer: LayerId,
    /// `advisory` or `binding`.
    pub strength: String,
    pub canonical_id: String,
}

/// One chunk of a page section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageChunkDto {
    pub canonical_id: String,
    /// Whether the chunk stores its position within the section.
    pub index_known: bool,
}

/// A page that a link could name, and the layers that hold it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageCandidateDto {
    pub page_key: String,
    /// Every visible layer with a live section of the page, most authoritative first.
    pub layers: Vec<LayerId>,
}

/// One citation or link of a section, resolved through the page rule at read time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageCitationDto {
    /// `cite` for an `elastane:` address, `link` for a `.md` link or a wiki-link.
    #[serde(default = "default_citation_kind")]
    pub kind: String,
    /// `md` or `wiki`. Absent on the summary entry of a section's overflow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax: Option<String>,
    /// The cited page key for a `cite` and a path-form link. The name as written for a wiki-link. Absent when the stored
    /// entry names no page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The cited section anchor for a `cite`. The heading fragment as written for a link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
    /// The link as written in the section. Empty on the summary entry of a section's overflow, and on a redacted entry.
    #[serde(default)]
    pub raw: String,
    /// The server's secret scan redacted the entry, so its target is not stored. Its status is `unchecked`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
    /// `resolved`, `ambiguous`, `retired`, `missing` or `unchecked`. `ambiguous` is a link that more than one page
    /// answers, named in `candidates`. `unchecked` is an entry the read did not resolve: the page's version cannot be
    /// decided, the layers could not be read, the entry was redacted, or the section or call hit its bound. The note
    /// says which. A section's overflow is one `unchecked` entry with no address, and the note gives the count.
    #[serde(default)]
    pub status: String,
    /// How the target was found: `exact`, `filename`, `slug` or `alias`. Absent when nothing matched.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_kind: Option<String>,
    /// For `resolved`, the page the entry names. For `retired`, the retired page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    /// For a link whose fragment names exactly one section of the page, that section's anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// For `ambiguous`, every page the link could name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<PageCandidateDto>,
    /// For `resolved`, the layer whose copy of the page a read picks. For `retired`, the layer that holds the retired
    /// section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer: Option<LayerId>,
    /// The target section sits among older chunks. Set for `resolved` only. It is not the flag of the citing section,
    /// which the section carries.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub probably_stale: bool,
    /// For `retired`, the canonical ID of the live node that supersedes the section, when the lineage walk finds one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
    /// Why the status is what it is, when the status alone does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn default_citation_kind() -> String {
    "cite".to_owned()
}

/// One section of a page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageSectionDto {
    pub anchor: String,
    pub heading_path: Vec<String>,
    /// The section's raw text, without the enrichment prefixes, chunks joined by a blank line.
    pub text: String,
    /// The section has several chunks and not all of them store their position.
    #[serde(default)]
    pub order_unknown: bool,
    /// A chunk is older than the newest of the version, or two chunks claim one index.
    #[serde(default)]
    pub probably_stale: bool,
    /// Why chunks came back whole, once each. Empty when every chunk was cut.
    /// Values: `unknown_offset`, `offset_out_of_range`, `offset_not_on_boundary`, `prefix_shape`, `legacy_mismatch`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unstripped: Vec<String>,
    /// The known chunk indexes are not 0, 1, 2 and so on.
    #[serde(default)]
    pub non_contiguous: bool,
    /// The heading path came from splitting a joined string, and the split may be wrong.
    #[serde(default)]
    pub heading_path_ambiguous: bool,
    /// The section's `elastane:` citations and its `.md` and wiki-links, each resolved through the page rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub citations: Vec<PageCitationDto>,
    pub chunks: Vec<PageChunkDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageListRequest {
    /// List the pages this layer holds, each read from this layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    /// Cursor: the `next_after` of the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Rows per page. Defaults to 50 and is capped at 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// List only the pages whose key starts with this prefix. It must end in `:` or `/`, so it matches whole segments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// One row of a page listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageSummaryDto {
    pub page_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    pub chosen_layer: LayerId,
    /// `explicit`, `decree` or `priority`.
    pub chosen_by: String,
    pub holders: Vec<PageHolderDto>,
    /// The version token of the chosen layer's copy. Only an agent-written page has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Live sections of the chosen version, probably-stale ones included.
    pub section_count: usize,
    #[serde(default)]
    pub probably_stale_count: usize,
    #[serde(default)]
    pub hidden_decree_count: usize,
    /// The one-line summary of the chosen version, cut to a fixed length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Where the summary came from: `frontmatter.summary`, `frontmatter.description`, `first_paragraph` or `none`.
    /// `unreadable` means the page's text could not be read, so the row has no summary. `page_get` fails for it.
    #[serde(default)]
    pub summary_source: String,
    /// Live sections of the chosen version that carry no `cites` list. A full re-ingest adds it.
    #[serde(default)]
    pub sections_without_cites: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageListResponse {
    pub pages: Vec<PageSummaryDto>,
    /// Pass as `after` for the next page. Absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<String>,
    /// Live `ingest:doc:` IDs in the visible layers that form no page.
    #[serde(default)]
    pub unparseable_ids: usize,
    /// Pages the listing passed over because their version cannot be decided. `page_get` fails for each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undecidable: Vec<PageUndecidableDto>,
}

/// A page that a listing could not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageUndecidableDto {
    pub page_key: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageGetRequest {
    /// A page key or a section `canonical_id`.
    pub target: String,
    /// Return only the section with this anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    /// Read this layer's version of the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageGetResponse {
    pub page_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    pub chosen_layer: LayerId,
    /// `explicit`, `decree` or `priority`.
    pub chosen_by: String,
    /// Every visible layer with a live section, most authoritative first.
    pub holders: Vec<PageHolderDto>,
    /// The version token of the chosen layer's copy. Pass it as `expected_version` to write that layer. Only an
    /// agent-written page has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The page's frontmatter block, as written, without the `---` fences. Put it back at the top of the markdown, between
    /// fences, to keep it. Absent when the page has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_frontmatter: Option<String>,
    /// The sections in order. Only the one asked for, when the read named an anchor.
    pub sections: Vec<PageSectionDto>,
    /// Live sections of the chosen version, whether or not they are returned.
    pub section_count: usize,
    #[serde(default)]
    pub probably_stale_count: usize,
    /// Returned sections that carry no `cites` list, so their links are unknown. A full re-ingest adds it.
    #[serde(default)]
    pub sections_without_cites: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden_decrees: Vec<PageHiddenDecreeDto>,
    /// Live `ingest:doc:` IDs in the visible layers that form no page.
    #[serde(default)]
    pub unparseable_ids: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageBacklinksRequest {
    /// A page key or a section `canonical_id`.
    pub target: String,
    /// Read the citing pages from this layer only. A shadowed draft counts only with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    /// Cursor: the `next_after` of the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Rows per page. Defaults to 50 and is capped at 200.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One entry of a citing section that names the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageBacklinkEntryDto {
    /// The anchor of the citing section.
    pub section: String,
    /// `cite` for an `elastane:` address, `link` for a `.md` link or a wiki-link.
    pub kind: String,
    /// `md` or `wiki`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syntax: Option<String>,
    /// How the target was found: `exact`, `filename`, `slug` or `alias`.
    #[serde(default, rename = "match", skip_serializing_if = "Option::is_none")]
    pub match_kind: Option<String>,
    /// The cited anchor for a `cite`. The heading fragment as written for a link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
    /// The link as written in the citing section.
    #[serde(default)]
    pub raw: String,
    /// `resolved`, `ambiguous`, `retired` or `missing`. `ambiguous` is a link that more than one page answers, the target
    /// among them. `retired` is a link to a page or section that the target superseded, or to a target that is gone.
    #[serde(default)]
    pub status: String,
    /// The page the entry names: the target, or a page it superseded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<String>,
    /// For a link whose fragment names exactly one section of the target, that section's anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_section: Option<String>,
    /// For `retired`, the canonical ID of the live node that supersedes what the entry named, when the walk finds one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
    /// Why the status is what it is, when the status alone does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The citing section is probably stale. It is not the flag of the section that the entry names.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub probably_stale: bool,
}

/// One citing page and the entries of its sections that name the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageBacklinkDto {
    pub page_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The layer whose version of the citing page was read.
    pub layer: LayerId,
    /// Every visible layer with a live section of the citing page, most authoritative first. No version token.
    #[serde(default)]
    pub holders: Vec<PageHolderDto>,
    pub entries: Vec<PageBacklinkEntryDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageBacklinksResponse {
    /// The target page.
    pub page_key: String,
    /// The target section, when the request named a section address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// A visible layer holds a live section of the target page. When false, rows are the entries that name its key.
    #[serde(default)]
    pub target_live: bool,
    /// The layer whose version of the target a default read picks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_layer: Option<LayerId>,
    /// Every visible layer with a live section of the target page, most authoritative first. No version token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_holders: Vec<PageHolderDto>,
    /// Pages the target's sections superseded. A link to one reads `retired`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub predecessors: Vec<String>,
    /// The walk for `predecessors` hit its step or node bound with more to follow, so a link to an older name may be
    /// missing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub predecessors_truncated: bool,
    /// Entries that could name the target and did not resolve, so they are in no row. A redacted entry holds no target
    /// and is not counted.
    #[serde(default)]
    pub entries_withheld: usize,
    /// One row per citing page, sorted by page key.
    pub rows: Vec<PageBacklinkDto>,
    /// Pass as `after` for the next page. Absent on the last page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<String>,
    /// Live sections with no `cites` list in the chosen version of every decidable page the scan holds, so their links
    /// are unknown. The target's page and the pages before the cursor count, so it is the same on every cursor page. A
    /// full re-ingest adds it.
    #[serde(default)]
    pub sections_without_cites: usize,
    /// Pages the call passed over because their version cannot be decided. `page_get` fails for each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undecidable: Vec<PageUndecidableDto>,
}

/// Writes a whole page into the caller's own writable layer.
///
/// There is no target layer and no actor. The server derives both from the caller. A first write into a layer creates it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagePutRequest {
    /// The page's name. It must already be in normalized form: lowercase letters and digits joined by `-`.
    pub slug: String,
    /// The whole page. Optional frontmatter between `---` fences, then the body.
    pub markdown: String,
    /// The version token of the caller's layer copy that the text was edited from, or `absent` for a page the layer does
    /// not hold yet.
    pub expected_version: String,
}

/// What a page write did, and where a read of the page now goes.
///
/// A default read picks the most authoritative layer that holds the page, and the writer's layer is the least
/// authoritative one. When another layer holds the page, `chosen_layer` is not the layer written, and the draft is read
/// by naming `layer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagePutResponse {
    pub page_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The layer written.
    pub layer: LayerId,
    /// The version token the layer holds now. Pass it as `expected_version` to the next write.
    pub version: String,
    /// `written`, `unchanged` or `already_applied`. The last means the request had landed already, and nothing was
    /// written now.
    pub status: String,
    #[serde(default)]
    pub sections_created: usize,
    #[serde(default)]
    pub sections_updated: usize,
    #[serde(default)]
    pub sections_unchanged: usize,
    /// Sections the new version dropped. They are retired, not deleted.
    #[serde(default)]
    pub sections_retired: usize,
    /// The layer a default read of the page chooses now. Absent when the choice cannot be made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_layer: Option<LayerId>,
    /// `explicit`, `decree` or `priority`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_by: Option<String>,
    /// Every visible layer with a live section of the page, most authoritative first, the written layer included.
    pub holders: Vec<PageHolderDto>,
    /// Set when the write landed and the holders could not be read afterwards. `holders` and `chosen_layer` are then
    /// empty and mean nothing. The version and the status are still true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders_error: Option<String>,
}

/// Retires every live section of a page in one layer: the caller's own writable layer, or the layer named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageDeleteRequest {
    pub slug: String,
    /// The version token of the target layer's copy, as `page_get` returned it.
    pub expected_version: String,
    /// The layer to delete from. Absent means the caller's own writable layer. Another layer needs a write grant on it
    /// or a `page_publish` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageDeleteResponse {
    pub page_key: String,
    /// The layer the page was removed from.
    pub layer: LayerId,
    /// The version token the layer holds now. A layer with no live section holds `absent`.
    pub version: String,
    /// `deleted` or `already_applied`. The last means the request had landed already, and nothing was changed now.
    pub status: String,
    #[serde(default)]
    pub sections_retired: usize,
    /// The layer a default read of the page chooses now. Absent when no visible layer holds the page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_layer: Option<LayerId>,
    /// `explicit`, `decree` or `priority`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_by: Option<String>,
    /// Every visible layer that still holds a live section of the page.
    pub holders: Vec<PageHolderDto>,
    /// Set when the delete landed and the holders could not be read afterwards. `holders` and `chosen_layer` are then
    /// empty and mean nothing. The version and the status are still true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders_error: Option<String>,
}

/// Moves every live section of a page to a new slug in one layer: the caller's own writable layer, or the layer named.
///
/// There is no actor. The server derives it from the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRenameRequest {
    /// The page's current name.
    pub old_slug: String,
    /// The page's new name, in the same normalized form as any slug.
    pub new_slug: String,
    /// The version token of the target layer's copy of the old slug, as `page_get` returned it.
    pub expected_version: String,
    /// The layer to rename in. Absent means the caller's own writable layer. Another layer needs a write grant on it or
    /// a `page_publish` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

/// What a rename did, and where a read of the renamed page now goes. The holder fields describe the new slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRenameResponse {
    /// The page key under the new slug.
    pub page_key: String,
    /// The page key under the old slug. The layer's old sections are retired.
    pub old_page_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The layer written.
    pub layer: LayerId,
    /// The version token of the new slug's copy in the layer. Pass it as `expected_version` to the next write.
    pub version: String,
    /// `renamed` or `already_applied`. The last means the rename had landed already, and nothing was written now.
    pub status: String,
    /// Sections moved to the new slug.
    #[serde(default)]
    pub sections_moved: usize,
    /// The layer a default read of the new slug chooses now. Absent when the choice cannot be made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_layer: Option<LayerId>,
    /// `explicit`, `decree` or `priority`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_by: Option<String>,
    /// Every visible layer with a live section of the new slug, most authoritative first, the written layer included.
    pub holders: Vec<PageHolderDto>,
    /// Set when the rename landed and the holders could not be read afterwards. `holders` and `chosen_layer` are then
    /// empty and mean nothing. The version and the status are still true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holders_error: Option<String>,
}

/// Writes a past version of a page again, in one layer: the caller's own writable layer, or the layer named.
///
/// There is no actor. The server derives it from the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRestoreRequest {
    pub slug: String,
    /// The version token of a past version of the target layer's copy, such as one an earlier write returned.
    pub to_version: String,
    /// The version token of the target layer's copy now, or `absent` after a delete.
    pub expected_version: String,
    /// The layer to restore in. Absent means the caller's own writable layer. Another layer needs a write grant on it or
    /// a `page_publish` grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

/// What a restore did. It has the shape of a put, since a restore is written as one.
pub type PageRestoreResponse = PagePutResponse;

/// Copies the live version of a page in one layer into another layer, as a unit.
///
/// There is no actor. The server derives it from the caller. The target layer must exist, unless it is the caller's own
/// writable layer, which a first write creates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagePublishRequest {
    pub slug: String,
    /// The layer to write the page into.
    pub to_layer: LayerId,
    /// The version token of the target layer's copy, or `absent` for a first publish.
    pub expected_version: String,
    /// The version token of the source layer's copy, as `page_get` returned it. Only reviewed text ships.
    pub expected_source_version: String,
    /// The layer to copy from. Absent means the caller's own writable layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_layer: Option<LayerId>,
}

/// What a publish did. It has the shape of a put, and its holder fields describe the target layer's page.
pub type PagePublishResponse = PagePutResponse;

// ---------------------------------------------------------------------------
// Memory CRUD protocol DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryUpdateRequest {
    pub canonical_id: String,
    /// New content. When absent, the body, its embedding and the embedding's config ID are kept
    /// together and nothing is re-embedded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_type: Option<String>,
    /// Keys to set or overwrite. Other metadata keys are kept. A map value is replaced whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<HashMap<String, serde_json::Value>>,
    /// Keys to remove. A key may not appear here and in `metadata`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove_metadata: Option<Vec<String>>,
    /// The layer whose copy to update. Without it, the caller's writable layer if it holds the ID,
    /// else the only visible holder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    /// The write contract revision the client expects.
    ///
    /// It is always serialized, so no client can leave it out. [`MemoryUpdateRequest::new`] sets it
    /// to [`WRITE_REVISION`]. A request from an older client has none and reads as 0.
    #[serde(default)]
    pub write_revision: u32,
    /// When set, changes the decree strength of the revised node (`"advisory"`
    /// or `"binding"`). When absent, an existing decree is preserved across the
    /// revision; clearing a decree is the separate clear-decree operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decree_strength: Option<String>,
}

impl MemoryUpdateRequest {
    /// An update that names only the ID and the actor, carrying the current write revision.
    ///
    /// Every client builds an update from this, so the revision is never forgotten. Callers fill
    /// the fields they change with struct update syntax.
    pub fn new(canonical_id: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            canonical_id: canonical_id.into(),
            content: None,
            actor: actor.into(),
            memory_type: None,
            metadata: None,
            remove_metadata: None,
            layer_id: None,
            write_revision: WRITE_REVISION,
            decree_strength: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryUpdateResponse {
    pub canonical_id: String,
    pub layer_id: LayerId,
    /// Every visible layer that holds the ID, most authoritative first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holder_layers: Vec<LayerId>,
    /// Layers whose copy a read prefers over the one written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadowed_by: Vec<LayerId>,
}

/// Clears the decree on a node, demoting it to an ordinary authority-layer fact.
/// The knowledge survives; only the `_decree_*` properties are stripped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClearDecreeRequest {
    pub canonical_id: String,
    pub actor: String,
    /// The layer whose copy to clear. Required when the caller's writable layer does not hold the
    /// ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearDecreeResponse {
    pub canonical_id: String,
    pub layer_id: LayerId,
    /// The decree strength that was cleared (`"advisory"` or `"binding"`).
    pub previous_strength: String,
    /// Every visible layer that held the ID, most authoritative first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holder_layers: Vec<LayerId>,
}

/// Certifies a fact in a named layer: stamps or replaces the reviewed-and-
/// validated attestation. The certifier identity is derived by the server from
/// the authenticated caller and is never taken from the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertifyRequest {
    pub layer_id: LayerId,
    pub canonical_id: String,
    /// Optional non-secret external review reference (a ticket ID or URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertifyResponse {
    pub canonical_id: String,
    pub layer_id: LayerId,
    /// Server-derived identity of the certifier.
    pub certified_by: String,
    /// When the certification was stamped (UTC milliseconds since Unix epoch).
    pub certified_at: i64,
    /// The external review reference, echoed back when one was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// Removes the certification from a fact in a named layer. The fact survives;
/// only the `_certification_*` properties are stripped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeCertificationRequest {
    pub layer_id: LayerId,
    pub canonical_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeCertificationResponse {
    pub canonical_id: String,
    pub layer_id: LayerId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryDeleteRequest {
    pub canonical_id: String,
    pub actor: String,
    /// The layer whose copy to delete. Required when the caller's writable layer does not hold the
    /// ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryDeleteResponse {
    pub deleted: bool,
    /// Every visible layer that held the ID before the delete, most authoritative first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holder_layers: Vec<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryDeleteAllRequest {
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    /// Report what the call would delete, and delete nothing.
    ///
    /// It is sent only when true. A server that predates it refuses the unknown field, so a preview against one fails
    /// instead of deleting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryDeleteAllResponse {
    pub deleted_count: usize,
    /// Nodes the call left alone because a pipeline owns them, per ID namespace. Absent when none were left.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub excluded_by_prefix: BTreeMap<String, usize>,
    /// Whether the call was a preview. A preview deletes nothing, so `deleted_count` is `0`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dry_run: bool,
    /// The layer a preview read, which is the layer the apply would delete from. Absent outside a preview.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    /// What a preview would delete. It is never cut. `0` outside a preview.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub would_delete_count: usize,
    /// The IDs a preview would delete, cut at a fixed bound. Empty outside a preview.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub would_delete_ids: Vec<String>,
    /// Whether `would_delete_ids` is shorter than `would_delete_count`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub would_delete_truncated: bool,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

impl MemoryDeleteAllResponse {
    /// Total nodes left alone because a pipeline owns them.
    pub fn excluded_count(&self) -> usize {
        self.excluded_by_prefix.values().sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryListRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Cursor: canonical_id of the last item on the previous page.
    ///
    /// Pair it with `after_layer`. An `after` alone resumes before every copy
    /// of that ID, and the page runs past `limit` until it has passed them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Cursor: layer of the last item on the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_layer: Option<LayerId>,
    /// Property filter, in the grammar `MemorySearchRequest::filter` uses. It applies before
    /// the page is cut, so the cursor stays correct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryListItem {
    pub canonical_id: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_type: Option<String>,
    pub source_layer: LayerId,
    pub properties: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryListResponse {
    pub memories: Vec<MemoryListItem>,
    pub total_count: usize,
    pub has_more: bool,
}

/// Outcome of an upsert operation against a single canonical_id.
///
/// Populated on `MemoryAddResponse::upsert_outcome` only when the request
/// carried `dry_run: true`; on real writes the field is `None` because the
/// node has actually been written and the rest of the response carries the
/// resulting `canonical_id` directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpsertOutcome {
    /// No node existed for the supplied `canonical_id`; a fresh node would be
    /// inserted on a real write.
    Created,
    /// A node existed and the diff against the supplied properties was
    /// non-empty; the existing node would be retired and replaced on a real
    /// write.
    Updated,
    /// A node existed and was identical to the supplied properties (after
    /// excluding `canonical_id` and the caller's `non_diffable` keys); a real
    /// write would be a no-op.
    Unchanged,
}

/// Maximum byte length of any single element in [`IngestionRunMeta::argv`].
///
/// The cap bounds wire payload size and protects against accidental dumping
/// of environment-derived strings into argv. Generously sized relative to the
/// whitelisted ingestion flags (`--directory`, `--catch-up`, `--since`,
/// `--instance`) so realistic invocations are never rejected.
pub const INGESTION_RUN_ARGV_ELEMENT_MAX_BYTES: usize = 4096;

/// Run-shared invocation provenance attached to a `/memory/add-batch` call.
///
/// Carries metadata that is identical for every item in the batch so it
/// travels once at the top level of the request rather than being duplicated
/// per item. Operator identity is deliberately *not* in this struct: the
/// server reads it from `AuthenticatedUser` in remote mode or from the local
/// OS user/hostname in local mode, so the client cannot misattribute a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestionRunMeta {
    pub run_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_repo_revision: Option<String>,
    pub argv: Vec<String>,
}

impl IngestionRunMeta {
    /// Validates the block against the protocol contract. Called before any
    /// item-level work so a malformed block aborts the whole batch loudly
    /// without partial side effects.
    pub fn validate(&self) -> Result<(), String> {
        uuid::Uuid::parse_str(&self.run_uuid)
            .map_err(|e| format!("ingestion_run.run_uuid is not a valid UUID: {e}"))?;
        for (i, arg) in self.argv.iter().enumerate() {
            if arg.len() > INGESTION_RUN_ARGV_ELEMENT_MAX_BYTES {
                return Err(format!(
                    "ingestion_run.argv[{i}] exceeds {} bytes (got {})",
                    INGESTION_RUN_ARGV_ELEMENT_MAX_BYTES,
                    arg.len()
                ));
            }
        }
        Ok(())
    }
}

/// Maximum number of [`IngestionRunException`] entries retained on a single
/// run's persisted report.
///
/// The exception list is bounded by failure count rather than corpus size, but a
/// pathological reject-heavy run could still produce thousands of entries; the
/// cap keeps the inline report on the `IngestionRun` node bounded. When the cap
/// is reached, [`IngestionRunReport::exceptions_truncated`] is set and
/// [`IngestionRunReport::total_exceptions`] continues to count every exception
/// observed so the operator can tell the list was clipped.
pub const MAX_RUN_REPORT_EXCEPTIONS: usize = 256;

/// A single non-persisting outcome recorded on an [`IngestionRunReport`].
///
/// Currently only secret-scan rejections are captured (`kind ==
/// "secret_rejected"`); the `kind` field exists so future non-persisting
/// outcomes can extend the list without a wire-shape change. Matched bytes never
/// appear here — the fields mirror [`MemoryAddRejection`], so the `context`
/// window is the elided form (matched span replaced by `[...]`) and the no-leak
/// disclosure contract is inherited verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestionRunException {
    /// The outcome class. Currently always `"secret_rejected"`.
    pub kind: String,
    /// Identifier of the offending item (source page id, path, or `item[N]`),
    /// when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The scanner rule that fired, when the exception is a secret rejection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Byte offset of the matched span's first byte in the offending content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    /// Elided context window: a small slice of surrounding text with the matched
    /// span replaced by `[...]`. The matched bytes never appear in this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    /// One-line remediation pointer the operator can act on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Compact, cumulative outcome report persisted on an `IngestionRun` node.
///
/// Records only the outcomes the shared add-batch service authoritatively
/// observes: the `created` / `updated` / `unchanged` upsert tallies and the
/// bounded secret-rejected [`exceptions`](Self::exceptions) list. Connector- and
/// GC-level outcomes (skipped, failed-to-fetch, retired) are deliberately not
/// recorded here — they are produced outside the service path and would be
/// client-asserted. The report accumulates across the multiple add-batch
/// sub-batches of a single run (joined by `run_uuid`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IngestionRunReport {
    /// Count of items that created a new node.
    pub created: u64,
    /// Count of items that updated an existing node.
    pub updated: u64,
    /// Count of items whose upsert was a no-op.
    pub unchanged: u64,
    /// Bounded list of non-persisting outcomes (secret rejections), capped at
    /// [`MAX_RUN_REPORT_EXCEPTIONS`].
    pub exceptions: Vec<IngestionRunException>,
    /// `true` when more exceptions were observed than the cap retains.
    pub exceptions_truncated: bool,
    /// Total exceptions observed across the run, including any beyond the cap.
    pub total_exceptions: u64,
}

impl IngestionRunReport {
    /// Folds `other`'s tallies and exceptions into `self`. Counts add; exceptions
    /// append until [`MAX_RUN_REPORT_EXCEPTIONS`] is reached, after which further
    /// entries are dropped from the list but still counted in
    /// [`total_exceptions`](Self::total_exceptions) and flagged via
    /// [`exceptions_truncated`](Self::exceptions_truncated).
    pub fn merge(&mut self, other: IngestionRunReport) {
        self.created += other.created;
        self.updated += other.updated;
        self.unchanged += other.unchanged;
        self.total_exceptions += other.total_exceptions;
        for exc in other.exceptions {
            if self.exceptions.len() < MAX_RUN_REPORT_EXCEPTIONS {
                self.exceptions.push(exc);
            } else {
                self.exceptions_truncated = true;
            }
        }
        // A merged-in report may itself have been truncated.
        self.exceptions_truncated |= other.exceptions_truncated;
    }

    /// Records one secret-rejection exception, honoring the cap and updating the
    /// truncation/total bookkeeping.
    pub fn push_exception(&mut self, exc: IngestionRunException) {
        self.total_exceptions += 1;
        if self.exceptions.len() < MAX_RUN_REPORT_EXCEPTIONS {
            self.exceptions.push(exc);
        } else {
            self.exceptions_truncated = true;
        }
    }
}

/// Where a run's content came from, for routing.
///
/// The server matches routing rules against it. Serde cannot deny unknown fields on an internally tagged enum, so
/// reading goes through a flat struct that does, and a field the kind does not take is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", try_from = "RawRouteSource")]
pub enum RouteSourceDto {
    /// A git checkout on a named branch.
    Branch { name: String },
    /// A git checkout with no branch.
    Detached,
    /// A run with no git checkout, such as a connector.
    NotAGitSource,
    /// An explicit tier that skips rule matching.
    TargetTier { tier: String },
}

/// The flat wire form of [`RouteSourceDto`], which can deny unknown fields.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRouteSource {
    kind: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    tier: Option<String>,
}

impl TryFrom<RawRouteSource> for RouteSourceDto {
    type Error = String;

    fn try_from(raw: RawRouteSource) -> Result<Self, String> {
        let RawRouteSource { kind, name, tier } = raw;
        let reject = |field: &str| format!("route source `{kind}` takes no `{field}` field");
        let require = |field: &str| format!("route source `{kind}` needs a `{field}` field");
        match kind.as_str() {
            "branch" => {
                if tier.is_some() {
                    return Err(reject("tier"));
                }
                name.map(|name| Self::Branch { name }).ok_or_else(|| require("name"))
            }
            "target-tier" => {
                if name.is_some() {
                    return Err(reject("name"));
                }
                tier.map(|tier| Self::TargetTier { tier })
                    .ok_or_else(|| require("tier"))
            }
            "detached" | "not-a-git-source" => {
                if name.is_some() {
                    return Err(reject("name"));
                }
                if tier.is_some() {
                    return Err(reject("tier"));
                }
                Ok(if kind == "detached" {
                    Self::Detached
                } else {
                    Self::NotAGitSource
                })
            }
            other => Err(format!(
                "unknown route source `{other}` (expected: branch, detached, not-a-git-source, target-tier)"
            )),
        }
    }
}

/// Asks the server which layer a run writes to, before the run writes anything.
///
/// The session header supplies the principal, the active layers, and the requested selectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteResolveRequest {
    pub source: RouteSourceDto,
    /// The repo's `default_branch` value, when its `.elastane.toml` has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    /// The repo's `[ingest.target]` selectors, which pick the layer inside a shared tier. Omitted when the repo has
    /// none. The server refuses a map that is not a subset of the selectors the session asked for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub write_target: BTreeMap<String, String>,
    /// The catch-up state the run wants with the answer. Omitted by a caller that only wants the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catch_up: Option<CatchUpQuery>,
}

/// Which catch-up records of the target layer a route resolution returns.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatchUpQuery {
    /// The repo identity commit IDs use. Selects the repo's ingested tips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// The first segments of the doc IDs the run may write, marker included. Each selects a set of skip entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doc_keys: Vec<String>,
}

/// An ingested commit tip and the commits behind it that never landed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestTipDto {
    pub sha: String,
    /// Commits a secret scan rejected. Every later run sends them again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_missing: Vec<String>,
}

/// The catch-up records of a target layer that a run asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchUpState {
    /// The repo's tips, oldest first.
    #[serde(default)]
    pub tips: Vec<IngestTipDto>,
    /// For each requested doc key, the content hash of every file whose chunks all landed, by relative path.
    #[serde(default)]
    pub doc_skip: BTreeMap<String, BTreeMap<String, String>>,
    /// For each requested doc key, the alias form of the files that were chunked with a `path_alias`, by relative path.
    ///
    /// It is the first segment of the alias. A file with no entry here was chunked without one. A client that does not
    /// read it ignores it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub doc_skip_forms: BTreeMap<String, BTreeMap<String, String>>,
    /// For each requested doc key, the coordinate version of the files whose chunks were sent with coordinates, by
    /// relative path.
    ///
    /// A file with no entry here was recorded before coordinates existed, so a run that writes them reads it as
    /// changed. A client that does not read it ignores it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub doc_skip_coordinate_versions: BTreeMap<String, BTreeMap<String, u32>>,
}

/// The answer to a route resolution. Later fields are additive, and unknown fields are ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteResolveResponse {
    pub layer_id: LayerId,
    pub tier: String,
    /// The rule that matched, or `None` when no rule applied or an explicit tier skipped the rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RoutingRuleDto>,
    pub authorization: RouteAuthorizationDto,
    /// Whether the target is the principal's own identity-tier layer.
    ///
    /// A response without the field reads as `false`, a shared target. That is the safe direction for a client that
    /// uses it to decide whether uncommitted files may be written.
    #[serde(default)]
    pub identity_target: bool,
    /// Whether the server understands the repo-scoped doc ID forms and the form-migration step.
    ///
    /// A client mints the new forms and sends a migration only when this is true. A response without the field reads
    /// as `false`, so a server that cannot retire a file's legacy pages never sees IDs it would leave beside them.
    #[serde(default)]
    pub repo_scoped_doc_ids: bool,
    /// Whether the server secret-scans the `cites` link entries a chunk carries in its metadata.
    ///
    /// A client writes `cites` only when this is true. A server that stores metadata without scanning it would keep
    /// link text the body policy would have redacted. A response without the field reads as `false`, so the client
    /// writes no `cites` for the run.
    #[serde(default)]
    pub scans_cites: bool,
    /// Whether the server runs the form-migration step in its widened shape.
    ///
    /// The widened shape retires the other pages that name a file, whatever the file's identity form was. A client sends
    /// it, and sends the alias form with each skip entry, only when this is true. A response without the field reads as
    /// `false`, so the client sends the narrower shape or none.
    #[serde(default)]
    pub retires_identity_forms: bool,
    /// Whether the server writes the source coordinates an item carries, and records the coordinate version of each
    /// skip entry.
    ///
    /// A client sends coordinates and the version only when this is true. A response without the field reads as
    /// `false`, so an older server never sees a field it would refuse, and the client does not read a missing version as
    /// a change.
    #[serde(default)]
    pub source_coordinates: bool,
    /// Whether the server takes the run-start and run-completion requests that record a source listing.
    ///
    /// A client sends either only when this is true. A response without the field reads as `false`, so the client
    /// ingests as before, records no listing, and warns once that deletion detection is off for that server.
    #[serde(default)]
    pub source_listings: bool,
    /// Whether the server keeps listing history: the lineage of a git listing, the protecting set, and the absence
    /// records a listing makes.
    ///
    /// A client sends a git listing, and the history fields of the run-start and run-completion requests, only when this
    /// is true. A response without the field reads as `false`, so a client records no git listing for that server.
    #[serde(default)]
    pub listing_history: bool,
    /// The catch-up records the request asked for. Absent when it asked for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catch_up: Option<CatchUpState>,
}

/// A finished run's tip, which the server adds to the target layer's tip set.
///
/// It rides on the run's last batch. The server records the tip only when `sha` is the revision the batch's
/// `ingestion_run` names. It needs the batch's routing input, since the tip set belongs to the routed layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TipAdd {
    pub repo: String,
    pub sha: String,
    /// Commits a secret scan rejected during the run. They become the tip's known-missing list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected_shas: Vec<String>,
    /// Known-missing commits the run sent again and the server accepted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_shas: Vec<String>,
}

/// A document file whose chunks are all in the batch, at `first_item .. first_item + item_count`.
///
/// After the batch the server records `content_hash` as the file's skip entry, unless any of the chunks was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocFileDone {
    /// The first segment of the file's doc IDs, marker included.
    pub key: String,
    pub relative_path: String,
    pub content_hash: String,
    pub first_item: usize,
    pub item_count: usize,
    /// The first segment of the `path_alias` the file was chunked with. Set only for a page-ID file, and only against a
    /// server that retires identity forms. The server records it beside the hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_form: Option<String>,
    /// The coordinate version the file's chunks were sent with. Set only against a server that records coordinates. The
    /// server refuses it unless every chunk of the file carries coordinates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinate_version: Option<u32>,
}

/// Why the write to the routed layer is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteAuthorizationDto {
    /// `unrestricted`, `own-layer`, `service-only`, or `explicit-grant`.
    pub basis: String,
    /// The matched grant, for `explicit-grant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

/// The routing input every ingestion batch carries. The server resolves it again and rejects a batch whose answer
/// differs from `target_layer_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingInput {
    pub source: RouteSourceDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    /// The `[ingest.target]` selectors the pre-flight resolution used. Omitted when the repo has none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub write_target: BTreeMap<String, String>,
    /// The layer the pre-flight resolution returned.
    pub target_layer_id: LayerId,
}

/// The two ID segments that name one document page: the first segment, marker included, and the second.
///
/// A path-form page is `(first segment, relative path)`. A page-ID page is `(source system, page ID)`. Every chunk of
/// the page has a doc ID that starts `ingest:doc:{namespace}:{name}:`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocPageKey {
    pub namespace: String,
    pub name: String,
}

/// One file of a run's listing, with the page it writes and the other forms the server may find for it.
///
/// The client names the keys and the server computes what to retire. A file's own page is never retired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigratedFile {
    /// The page the file's own chunks are written under. It is never retired.
    pub own: DocPageKey,
    /// The legacy-form page of the same file: this run's `--directory` basename and the path relative to it. Set only
    /// when the run mints a repo or corpus form, since only then is the legacy page another form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy: Option<DocPageKey>,
    /// The path-form page this run mints for the file. A page-ID file's own page differs from it. A page-ID page whose
    /// `path_alias` names this key is another form of the file too. Absent in the narrower shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<DocPageKey>,
}

/// The form-migration step of an ingest run.
///
/// It rides on the run's last request, which carries no items. For each file the server retires the other live pages
/// that name it, but only when the file's own page has live chunks in the layer. It then links each new section to the
/// old section with the same anchor. The request needs the batch's routing input. With `dry_run` on the batch, the
/// server reports the targets and retires nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormMigrationRequest {
    pub files: Vec<MigratedFile>,
    /// Every page ID the whole run claims, not only the ones in `files`. A long listing goes in several requests, and
    /// each carries the whole set, so a page that another request's file owns is never retired.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claimed: Vec<DocPageKey>,
    /// The run's corpus `source_system`. Only page-ID pages in it can match a legacy-form alias, since a basename
    /// key is not unique across sources. A request with none matches no page-ID page by a legacy-form alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_system: Option<String>,
}

/// What a form-migration step found and did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormMigrationReport {
    /// The files in the request.
    #[serde(default)]
    pub files: usize,
    /// The pages of another form that were live beside a live page of the file's own. On a dry run these are the
    /// targets.
    #[serde(default)]
    pub targets: usize,
    /// Files whose own page has no live chunk in the layer, so nothing was retired for them.
    #[serde(default)]
    pub own_not_live: usize,
    /// The nodes of other forms retired. Zero on a dry run.
    #[serde(default)]
    pub retired_nodes: usize,
    /// The `SUPERSEDES` edges written. Zero on a dry run.
    #[serde(default)]
    pub edges: usize,
}

/// Marks the start of a run that will send a source listing, before the run walks its source.
///
/// The server stamps a pending-run record with its own clock, keyed by `run_uuid`, and records the principal. A page
/// written after that moment is newer than the listing. The request is a class-1 data-plane write of one record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingRunStartRequest {
    pub run_uuid: String,
    /// The routing input the run's batches carry. The server resolves it again, as for a batch.
    pub routing: RoutingInput,
    /// What the run is about to list, so the answer can carry the history the run needs. Set only by a git run, and only
    /// against a server whose route answer says it keeps listing history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ListingHistoryQuery>,
}

/// The lineage of a git listing: the remote that HEAD's branch tracks, and the branch.
///
/// The remote is the normalized URL, so a fork's `main` stays apart from upstream's. A checkout with no remote has an
/// empty one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitLineageDto {
    pub remote: String,
    pub branch: String,
}

/// The listing a git run is about to take, so the server can say which earlier listings bear on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingHistoryQuery {
    /// The source: `@repo/{identity}`.
    pub source: String,
    /// The source-relative directory the run walks, with no trailing slash. Empty for the source's root.
    pub scope: String,
    pub lineage: GitLineageDto,
}

/// One earlier listing the server still holds, as far as a client needs to know to test its ancestry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetainedListingDto {
    pub scope: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<GitLineageDto>,
}

/// The last listed revision of another git identity in the layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameCandidateDto {
    pub source: String,
    pub revision: String,
}

/// The listing history that bears on a run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingHistoryDto {
    /// The retained listings of the query's scope and of every scope that encloses it or lies under it, and the retained
    /// listings of the query's lineage in any scope.
    #[serde(default)]
    pub retained: Vec<RetainedListingDto>,
    /// On the first run of the source in the layer: the last listed revision of each other git source in the layer.
    #[serde(default)]
    pub rename_candidates: Vec<RenameCandidateDto>,
}

/// The server's answer to a run-start request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingRunStartResponse {
    /// The server time of the stamp, in milliseconds since the Unix epoch.
    pub started_at_ms: i64,
    /// The history the request asked for. Absent when it asked for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<ListingHistoryDto>,
}

/// What kind of source a listing speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListingSourceKind {
    /// A doc source: `@repo/{identity}` or `@corpus/{name}`. Entries are source-relative paths.
    Doc,
    /// A connector source: `{source_system}:{source_collection}`. Entries are page IDs.
    Connector,
}

/// One source page or file a run saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingEntry {
    /// The source-relative path of a doc, or the page ID of a connector page.
    pub path: String,
    /// Whether git tracked the file at the run's HEAD. Set on every entry of a git listing, and on none other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracked: Option<bool>,
}

/// The last page of a listing carries this, and the server stamps the run complete when it arrives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingCompletion {
    pub kind: ListingSourceKind,
    /// The source: `@repo/{identity}`, `@corpus/{name}` or `{source_system}:{source_collection}`.
    pub source: String,
    /// The source-relative directory the run walked, with `/` separators and no trailing slash. Empty for the source's
    /// root and for a connector.
    pub scope: String,
    /// How many pages the listing has, this one included.
    pub total_pages: u32,
    /// How many entries the pages hold in all.
    pub total_entries: u64,
    /// The commit a git listing was taken at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// The normalized base URL a connector listing speaks for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// What a git listing adds: its lineage, and the history the client tested locally. Set only on a `@repo/` listing,
    /// and only against a server whose route answer says it keeps listing history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git: Option<ListingGitFacts>,
}

/// The facts a git run reports with its listing.
///
/// Ancestry is the client's word. The server trusts the set, as it trusts the tip a run reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingGitFacts {
    pub lineage: GitLineageDto,
    /// The retained revisions the client found equal to or an ancestor of the listing's revision, and present locally.
    #[serde(default)]
    pub ancestors: Vec<String>,
    /// Scopes the run closes out: each has an entry for this lineage, its root is absent from the revision's tree, and
    /// the entry's revision is an ancestor. Each gets an empty listing at the revision.
    #[serde(default)]
    pub closeouts: Vec<String>,
}

/// One page of a run's listing. Entries have set semantics, and a page sent again replaces itself.
///
/// The last page carries `completion`. The server refuses a principal other than the one that started the run, and a
/// source in the legacy form. A page sent again, or the stamp sent again, changes nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingCompleteRequest {
    pub run_uuid: String,
    pub routing: RoutingInput,
    /// The page's number, from zero.
    pub page: u32,
    pub entries: Vec<ListingEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion: Option<ListingCompletion>,
}

/// The server's answer to a listing page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingCompleteResponse {
    /// Whether the run is now stamped complete.
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryAddBatchRequest {
    pub items: Vec<MemoryAddRequest>,
    /// Optional invocation provenance for the batch. When present, the server
    /// validates the block before any item is processed and links every
    /// ingested Memory node to a layer-local `IngestionRun` node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingestion_run: Option<IngestionRunMeta>,
    /// When `true`, the server runs the read-compare step for each item and
    /// returns the predicted [`UpsertOutcome`] without writing nodes,
    /// generating embeddings, or recording timeline entries.
    #[serde(default)]
    pub dry_run: bool,
    /// The write contract revision the client expects. Set when any item carries agent metadata or
    /// a `canonical_id` field. Ingestion leaves it unset, so a new CLI keeps ingesting into an old
    /// server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_revision: Option<u32>,
    /// Where the run's content came from and the layer it resolved to. Omitted, never null, when the client has no
    /// routing to declare, so a server that predates routing never sees the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<RoutingInput>,
    /// The run's tip, set on its last batch. Omitted, never null, so a server that predates catch-up state never sees
    /// it. The server refuses it without `routing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip: Option<TipAdd>,
    /// Files whose chunks all sit in this batch. Omitted when empty, and refused without `routing`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doc_files: Vec<DocFileDone>,
    /// The run's form-migration step, set on its last request. Omitted, never null. The server refuses it without
    /// `routing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_migration: Option<FormMigrationRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryAddBatchResponse {
    pub results: Vec<MemoryAddResponse>,
    /// What the request's form-migration step found and did. Absent when the request carried none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_migration: Option<FormMigrationReport>,
}

// ---------------------------------------------------------------------------
// Ingestion-run query protocol DTOs
// ---------------------------------------------------------------------------

/// Query for persisted `IngestionRun` summaries. Reads run through the same
/// server-side `LayerStack` read path as `memory_search`, so the `read_scope`
/// and `retired_at` filters apply with no new authorization surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestionRunListRequest {
    /// Restrict to a single layer; otherwise the session's active layers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    /// Restrict to a single run by its UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Cursor: `canonical_id` of the last run on the previous page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

/// One persisted ingestion run, its invocation provenance, and its compact
/// outcome report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestionRunSummary {
    pub run_uuid: String,
    pub canonical_id: String,
    pub layer_id: LayerId,
    pub started_at: i64,
    pub operator_identity: String,
    pub operator_identity_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_repo_revision: Option<String>,
    pub argv: Vec<String>,
    pub report: IngestionRunReport,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestionRunListResponse {
    pub runs: Vec<IngestionRunSummary>,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryHistoryRequest {
    pub canonical_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryHistoryResponse {
    pub entries: Vec<ChangelogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStatsRequest {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStatsResponse {
    /// Layers refusing writes until the server restarts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fenced_layers: Vec<String>,
    pub total_memories: u64,
    pub per_layer: Vec<LayerStatsDto>,
    /// The bytes the timeline database holds on disk. Absent when the server has none yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerStatsDto {
    /// Durable page audit entries still waiting for the timeline copier.
    #[serde(default)]
    pub pending_page_audit: u64,
    pub layer_id: LayerId,
    /// Live nodes.
    pub count: u64,
    /// Retired nodes that have a canonical ID. A rewrite of a node retires its earlier copy and nothing purges it.
    #[serde(default)]
    pub retired: u64,
    /// Live and retired nodes per ID namespace, sorted by label. A namespace with no node is left out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub namespaces: Vec<NamespaceStatsDto>,
}

/// The nodes of one ID namespace in one layer.
///
/// The namespace is the longest of `ingest:doc:`, `ingest:commit:`, `ingest:`, `wiki:page:`, `page:`, `fact:`,
/// `entity:` and `ref:` that the canonical ID starts with. Any other ID is `other`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceStatsDto {
    pub namespace: String,
    pub live: u64,
    pub retired: u64,
}

// ---------------------------------------------------------------------------
// Memory config protocol DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryConfigRequest {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryConfigResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extraction_model: Option<String>,
    pub active_layers: Vec<LayerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_layer: Option<LayerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

// ---------------------------------------------------------------------------
// Memory summarize protocol DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemorySummarizeRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySummarizeResponse {
    pub original_count: usize,
    pub summarized_count: usize,
    pub layer_id: LayerId,
    /// Nodes the call left alone because a pipeline owns them, per ID namespace. Absent when none were left.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub excluded_by_prefix: BTreeMap<String, usize>,
    /// Memories left live because they carry a decree, or a decree strength the server cannot read. They are neither
    /// summarized nor retired. Absent when none were left.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub excluded_decreed: usize,
}

impl MemorySummarizeResponse {
    /// Total nodes left alone because a pipeline owns them.
    pub fn excluded_count(&self) -> usize {
        self.excluded_by_prefix.values().sum()
    }
}

// ---------------------------------------------------------------------------
// Memory export/import protocol DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryExportRequest {
    pub canonical_id: String,
    /// Export this layer's copy. Without it, the copy in the most authoritative visible layer is
    /// exported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryExportResponse {
    pub subgraph: Subgraph,
    /// Every visible layer that holds the ID, most authoritative first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub holder_layers: Vec<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryImportRequest {
    pub subgraph: Subgraph,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_id: Option<LayerId>,
    pub actor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryImportResponse {
    pub canonical_id: String,
    pub layer_id: LayerId,
    /// Whether the import dropped or replaced a carried commit `_coord_source`: 1 for a commit that did, 0 for any
    /// import that did not. A server built before the field omits it, and a client then shows the count as not
    /// reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discarded_commit_sources: Option<usize>,
}

// ---------------------------------------------------------------------------
// Elastane-specific tool DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTiersRequest {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierInfoDto {
    pub name: String,
    pub priority: u32,
    pub layer_count: usize,
    pub consensus_threshold: usize,
    /// Whether automatic consensus materialization is enabled for this tier.
    /// Defaults false so payloads from before the field deserialize cleanly.
    #[serde(default)]
    pub auto_materialize: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTiersResponse {
    pub tiers: Vec<TierInfoDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListLayersRequest {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerInfoDto {
    pub layer_id: LayerId,
    pub name: String,
    pub tier: String,
    pub priority: u32,
    pub selectors: BTreeMap<String, String>,
    pub writable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_layer_id: Option<LayerId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListLayersResponse {
    pub layers: Vec<LayerInfoDto>,
}

// ---------------------------------------------------------------------------
// Search protocol DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VectorQueryDto {
    pub property: String,
    pub query_vector: Vec<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ef: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextQueryDto {
    pub property: String,
    pub query_text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "type")]
pub enum RankingPolicyDto {
    Rrf { k: usize },
    PriorityWeighted { base_weight: f64 },
    RelevanceOnly,
}

impl Default for RankingPolicyDto {
    fn default() -> Self {
        Self::Rrf { k: 60 }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "type")]
pub enum PerLayerFusionDto {
    Rrf { k: usize },
    Weighted { text_weight: f64, vector_weight: f64 },
}

/// A layer's contribution to a hit's fused score in a search-explain
/// breakdown, listed only for layers that actually carried the hit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayerContributionDto {
    pub layer_id: LayerId,
    pub contribution: f64,
}

/// Classifies how a search-explain hit relates to the query. See
/// [`HitClassification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitClassificationDto {
    Direct,
    Derived,
    Expanded,
}

/// Certification status of a search hit. Absent when the fact carries no
/// certification. `Current` when the stored fingerprint matches the fact's
/// content; `Stale` when the content changed after review. Certification is
/// informational and never boosts rank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificationStatusDto {
    Current,
    Stale,
}

/// Stage-1 (within-layer) fusion breakdown for a search-explain hit. See
/// [`PerLayerFusionExplain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum PerLayerFusionExplainDto {
    Rrf {
        k: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text_contribution: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vector_contribution: Option<f64>,
    },
    Weighted {
        text_weight: f64,
        vector_weight: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text_contribution: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vector_contribution: Option<f64>,
    },
}

/// Stage-2 (cross-layer) fusion breakdown for a search-explain hit. See
/// [`CrossLayerFusionExplain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum CrossLayerFusionExplainDto {
    Rrf {
        k: usize,
        layer_contributions: Vec<LayerContributionDto>,
    },
    PriorityWeighted {
        base_weight: f64,
        layer_contributions: Vec<LayerContributionDto>,
    },
    RelevanceOnly {
        layer_contributions: Vec<LayerContributionDto>,
    },
    ConflictPolicy {
        contribution: f64,
    },
}

/// Graph-expansion provenance for a search-explain hit. See [`ExpansionExplain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpansionExplainDto {
    pub anchor_canonical_id: String,
    pub decay: f64,
    pub discount: f64,
}

/// Per-stage scoring breakdown for one search hit, present on
/// [`RankedHitDto`] only when [`MemorySearchRequest::explain`] was set. See
/// [`HitExplain`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HitExplainDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_layer_fusion: Option<PerLayerFusionExplainDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_layer_fusion: Option<CrossLayerFusionExplainDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion: Option<ExpansionExplainDto>,
    pub classification: HitClassificationDto,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiversityPolicyDto {
    pub lambda: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_k: Option<usize>,
}

/// Per-request override of the instance graph-expansion config. When present it
/// is authoritative: `enabled=false` forces expansion off for this request,
/// `enabled=true` forces it on. Omitted `decay` / `max_per_anchor` fall back to
/// the instance config's values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpansionRequestDto {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decay: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_per_anchor: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemorySearchRequest {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vector: Option<VectorQueryDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<TextQueryDto>,
    pub k: usize,
    #[serde(default)]
    pub ranking: RankingPolicyDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_layer_fusion: Option<PerLayerFusionDto>,
    #[serde(default)]
    pub include_derivations: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diversity: Option<DiversityPolicyDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expansion: Option<ExpansionRequestDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_names: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_score: Option<f64>,
    /// Opt-in per-hit scoring breakdown. When `true`, each hit's
    /// [`RankedHitDto::explain`] is populated. Normal search keeps its lean
    /// hot path when this is `false` (the default).
    #[serde(default)]
    pub explain: bool,
    /// Return only hits whose certification is current. Stale and uncertified
    /// hits are dropped. Applied server-side after fusion, so it is not carried
    /// into the engine query.
    #[serde(default)]
    pub certified_only: bool,
    /// Property filter. Keys are fully qualified, such as `meta.priority` or
    /// `frontmatter.author`. A value is a scalar (equality) or a list of scalars
    /// (membership). Both the text and the vector leg score only matching nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedHitDto {
    pub canonical_id: Option<String>,
    pub node_id: u64,
    pub score: f64,
    pub label: String,
    pub properties: HashMap<String, serde_json::Value>,
    pub source_layer: LayerId,
    pub source_priority: i32,
    /// Present only when the request set [`MemorySearchRequest::explain`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explain: Option<HitExplainDto>,
    /// Certification status of the hit, or absent when the fact is not
    /// certified. Never influences rank.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certification: Option<CertificationStatusDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemorySearchResponse {
    pub hits: Vec<RankedHitDto>,
}

/// Whether a `memory_related` anchor is a fact's `canonical_id` (the value an
/// agent already holds on a returned hit) or an entity name to resolve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKindDto {
    #[default]
    CanonicalId,
    EntityName,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRelatedRequest {
    pub anchor: String,
    #[serde(default)]
    pub anchor_kind: AnchorKindDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation_type: Option<String>,
    pub k: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryRelatedResponse {
    pub hits: Vec<RankedHitDto>,
}

// ---------------------------------------------------------------------------
// Structural graph queries — `graph neighbors` / `graph path`
// ---------------------------------------------------------------------------

/// A node surfaced by a structural graph query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNodeDto {
    pub canonical_id: String,
    pub label: String,
    pub properties: HashMap<String, serde_json::Value>,
}

/// One edge in a path or a neighbor's discovery edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathEdgeDto {
    pub edge_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation_type: Option<String>,
}

/// A node reached by a `graph neighbors` walk, with the BFS depth it was
/// discovered at, the node it was reached from, and the edge that reached it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeighborNodeDto {
    pub node: GraphNodeDto,
    pub depth: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub via: PathEdgeDto,
}

/// A connecting path: `nodes[0]` is the source, `nodes[len-1]` the target;
/// `edges[i]` connects `nodes[i]` to `nodes[i+1]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphPathDto {
    pub nodes: Vec<GraphNodeDto>,
    pub edges: Vec<PathEdgeDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNeighborsRequest {
    pub anchor: String,
    #[serde(default)]
    pub anchor_kind: AnchorKindDto,
    pub depth: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation_type: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphNeighborsResponse {
    pub neighbors: Vec<NeighborNodeDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphPathRequest {
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub anchor_kind: AnchorKindDto,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphPathResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<GraphPathDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphOrphansRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    pub missing: String,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphOrphansResponse {
    pub orphans: Vec<GraphNodeDto>,
}

/// Which edge direction(s) count toward a node's `graph aggregate` rank. For
/// asymmetric edges `In` and `Out` rank different things; `Both` sums them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateDirectionDto {
    #[default]
    In,
    Out,
    Both,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphAggregateRequest {
    /// Relation type to count. `None` counts every edge type (the `--all` case).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    #[serde(default)]
    pub direction: AggregateDirectionDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_type: Option<String>,
    pub limit: usize,
}

/// One ranked row: a node and the number of matching edges counted toward it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AggregateEntryDto {
    pub node: GraphNodeDto,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphAggregateResponse {
    pub entries: Vec<AggregateEntryDto>,
}

// ---------------------------------------------------------------------------
// Session protocol DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCreateRequest {
    #[serde(default)]
    pub selectors: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub project: ProjectActivationDto,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectActivationDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_languages: Option<Vec<String>>,
    #[serde(default)]
    pub contexts: Vec<PathLanguageContextDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathLanguageContextDto {
    pub path_prefix: String,
    pub languages: Vec<String>,
}

/// A layer that was activated but excluded by read-scope policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteredLayer {
    pub layer_id: LayerId,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCreateResponse {
    pub session_id: String,
    pub active_layer_ids: Vec<LayerId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writable_layer_id: Option<LayerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filtered_layers: Vec<FilteredLayer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDestroyRequest {
    pub session_id: String,
}

// ---------------------------------------------------------------------------
// Conversions: session DTOs ↔ core types
// ---------------------------------------------------------------------------

impl From<ProjectActivationDto> for ProjectActivationConfig {
    fn from(dto: ProjectActivationDto) -> Self {
        Self {
            default_languages: dto.default_languages,
            contexts: dto.contexts.into_iter().map(PathLanguageContext::from).collect(),
        }
    }
}

impl From<ProjectActivationConfig> for ProjectActivationDto {
    fn from(config: ProjectActivationConfig) -> Self {
        Self {
            default_languages: config.default_languages,
            contexts: config.contexts.into_iter().map(PathLanguageContextDto::from).collect(),
        }
    }
}

impl From<PathLanguageContextDto> for PathLanguageContext {
    fn from(dto: PathLanguageContextDto) -> Self {
        Self {
            path_prefix: dto.path_prefix,
            languages: dto.languages,
        }
    }
}

impl From<PathLanguageContext> for PathLanguageContextDto {
    fn from(ctx: PathLanguageContext) -> Self {
        Self {
            path_prefix: ctx.path_prefix,
            languages: ctx.languages,
        }
    }
}

impl SessionCreateRequest {
    pub fn into_activation(self) -> (ActivationContext, ProjectActivationConfig, Option<String>) {
        let activation = ActivationContext {
            selectors: self.selectors,
            file_path: None,
        };
        let project = ProjectActivationConfig::from(self.project);
        (activation, project, self.identity)
    }
}

// ---------------------------------------------------------------------------
// Conversions: protocol DTOs ↔ engine types
// ---------------------------------------------------------------------------

impl MemorySearchRequest {
    /// Converts the request, refusing a filter that cannot be applied as written.
    pub fn into_engine_request(self) -> Result<SearchRequest, elastane_core::Error> {
        let filter = match self.filter {
            Some(map) => MetadataFilter::from_json(map)?,
            None => None,
        };
        Ok(SearchRequest {
            label: self.label,
            vector: self.vector.map(|v| VectorQuery {
                property: v.property,
                query_vector: v.query_vector,
                ef: v.ef,
            }),
            text: self.text.map(|t| TextQuery {
                property: t.property,
                query_text: t.query_text,
            }),
            k: self.k,
            ranking: match self.ranking {
                RankingPolicyDto::Rrf { k } => RankingPolicy::Rrf { k },
                RankingPolicyDto::PriorityWeighted { base_weight } => RankingPolicy::PriorityWeighted { base_weight },
                RankingPolicyDto::RelevanceOnly => RankingPolicy::RelevanceOnly,
            },
            per_layer_fusion: self.per_layer_fusion.map(|p| match p {
                PerLayerFusionDto::Rrf { k } => PerLayerFusion::Rrf { k },
                PerLayerFusionDto::Weighted {
                    text_weight,
                    vector_weight,
                } => PerLayerFusion::Weighted {
                    text_weight,
                    vector_weight,
                },
            }),
            include_derivations: self.include_derivations,
            diversity: self.diversity.map(|d| DiversityPolicy {
                lambda: d.lambda,
                fetch_k: d.fetch_k,
            }),
            expansion: self.expansion.map(|e| ExpansionRequest {
                enabled: e.enabled,
                decay: e.decay,
                max_per_anchor: e.max_per_anchor,
            }),
            filter,
        })
    }
}

impl From<RankedHit> for RankedHitDto {
    fn from(hit: RankedHit) -> Self {
        // Derive the certification badge before the properties are consumed. A
        // malformed certification is treated as not-current for display; such
        // data is rejected at certify time, and search must not fail a whole
        // query over one bad hit.
        let certification = if hit.is_certified() {
            Some(if hit.certification_is_current().unwrap_or(false) {
                CertificationStatusDto::Current
            } else {
                CertificationStatusDto::Stale
            })
        } else {
            None
        };
        Self {
            canonical_id: hit.canonical_id,
            node_id: hit.node_id.0,
            score: hit.score,
            label: hit.label,
            properties: hit
                .properties
                .into_iter()
                .filter_map(|(k, v)| serde_json::to_value(&v).ok().map(|jv| (k, jv)))
                .collect(),
            source_layer: hit.source_layer,
            source_priority: hit.source_priority.value(),
            explain: None,
            certification,
        }
    }
}

impl RankedHitDto {
    /// As [`From<RankedHit>`], but also attaches the hit's search-explain
    /// breakdown.
    pub fn from_explained(hit: RankedHit, explain: HitExplain) -> Self {
        Self {
            explain: Some(explain.into()),
            ..Self::from(hit)
        }
    }
}

fn layer_contributions_dto(contributions: Vec<(LayerId, f64)>) -> Vec<LayerContributionDto> {
    contributions
        .into_iter()
        .map(|(layer_id, contribution)| LayerContributionDto { layer_id, contribution })
        .collect()
}

impl From<HitClassification> for HitClassificationDto {
    fn from(classification: HitClassification) -> Self {
        match classification {
            HitClassification::Direct => Self::Direct,
            HitClassification::Derived => Self::Derived,
            HitClassification::Expanded => Self::Expanded,
        }
    }
}

impl From<PerLayerFusionExplain> for PerLayerFusionExplainDto {
    fn from(explain: PerLayerFusionExplain) -> Self {
        match explain {
            PerLayerFusionExplain::Rrf {
                k,
                text_contribution,
                vector_contribution,
            } => Self::Rrf {
                k,
                text_contribution,
                vector_contribution,
            },
            PerLayerFusionExplain::Weighted {
                text_weight,
                vector_weight,
                text_contribution,
                vector_contribution,
            } => Self::Weighted {
                text_weight,
                vector_weight,
                text_contribution,
                vector_contribution,
            },
        }
    }
}

impl From<CrossLayerFusionExplain> for CrossLayerFusionExplainDto {
    fn from(explain: CrossLayerFusionExplain) -> Self {
        match explain {
            CrossLayerFusionExplain::Rrf { k, layer_contributions } => Self::Rrf {
                k,
                layer_contributions: layer_contributions_dto(layer_contributions),
            },
            CrossLayerFusionExplain::PriorityWeighted {
                base_weight,
                layer_contributions,
            } => Self::PriorityWeighted {
                base_weight,
                layer_contributions: layer_contributions_dto(layer_contributions),
            },
            CrossLayerFusionExplain::RelevanceOnly { layer_contributions } => Self::RelevanceOnly {
                layer_contributions: layer_contributions_dto(layer_contributions),
            },
            CrossLayerFusionExplain::ConflictPolicy { contribution } => Self::ConflictPolicy { contribution },
        }
    }
}

impl From<ExpansionExplain> for ExpansionExplainDto {
    fn from(explain: ExpansionExplain) -> Self {
        Self {
            anchor_canonical_id: explain.anchor_canonical_id,
            decay: explain.decay,
            discount: explain.discount,
        }
    }
}

impl From<HitExplain> for HitExplainDto {
    fn from(explain: HitExplain) -> Self {
        Self {
            text_score: explain.text_score,
            vector_score: explain.vector_score,
            per_layer_fusion: explain.per_layer_fusion.map(Into::into),
            cross_layer_fusion: explain.cross_layer_fusion.map(Into::into),
            expansion: explain.expansion.map(Into::into),
            classification: explain.classification.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Admin API — token management DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTokenCreateRequest {
    pub label: String,
    pub identity: String,
    pub principal_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminTokenCreateResponse {
    pub raw_token: String,
    pub token_hash: String,
    pub label: String,
    pub identity: String,
    pub principal_type: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfoDto {
    pub token_hash: String,
    pub label: String,
    pub identity: String,
    pub principal_type: String,
    pub created_at: i64,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminTokenListResponse {
    pub tokens: Vec<TokenInfoDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTokenRevokeRequest {
    pub hash_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminTokenRevokeResponse {
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_hash: Option<String>,
}

// ---------------------------------------------------------------------------
// Admin API — identity management DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdentityMapRequest {
    pub identity: String,
    pub selector_key: String,
    pub selector_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdentityMapResponse {
    pub identity: String,
    pub selector_key: String,
    pub selector_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdentityMapAttributeRequest {
    pub attribute_name: String,
    pub selector_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdentityMapAttributeResponse {
    pub attribute_name: String,
    pub selector_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityMappingDto {
    pub identity: String,
    pub selector_key: String,
    pub selector_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributeMappingDto {
    pub attribute_name: String,
    pub selector_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdentityListResponse {
    pub identity_mappings: Vec<IdentityMappingDto>,
    pub attribute_mappings: Vec<AttributeMappingDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdentityDeleteMapRequest {
    pub identity: String,
    pub selector_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdentityDeleteMapResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdentityDeleteAttributeRequest {
    pub attribute_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdentityDeleteAttributeResponse {
    pub deleted: bool,
}

// ---------------------------------------------------------------------------
// Admin API — policy management DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierPolicyDto {
    pub tier_name: String,
    pub activate_scope: String,
    pub read_scope: String,
    pub write_scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPolicySetRequest {
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activate_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_scope: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicySetResponse {
    pub policy: TierPolicyDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPolicyGetRequest {
    pub tier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicyGetResponse {
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit: Option<TierPolicyDto>,
    pub effective: TierPolicyDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicyListEntry {
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit: Option<TierPolicyDto>,
    pub effective: TierPolicyDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicyListResponse {
    pub policies: Vec<AdminPolicyListEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPolicyDeleteRequest {
    pub tier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminPolicyDeleteResponse {
    pub deleted: bool,
}

// ---------------------------------------------------------------------------
// Admin API — ingestion routing rule DTOs
// ---------------------------------------------------------------------------

/// A routing rule on the wire. `kind` is `branch`, `default-branch`, or
/// `catch-all`. `branch` is set for `branch` only. `position` is 1-based.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRuleDto {
    pub position: usize,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub target_tier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRouteAddRequest {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub target_tier: String,
    /// 1-based insert position. Omitted means append.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRouteAddResponse {
    pub rule: RoutingRuleDto,
    pub rules: Vec<RoutingRuleDto>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRouteListResponse {
    pub rules: Vec<RoutingRuleDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRouteDeleteRequest {
    pub position: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRouteDeleteResponse {
    pub deleted: RoutingRuleDto,
    pub rules: Vec<RoutingRuleDto>,
}

// ---------------------------------------------------------------------------
// Admin API — shared-tier layer DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSharedLayerCreateRequest {
    pub tier: String,
    #[serde(default)]
    pub selectors: std::collections::BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Validate and report without creating anything.
    #[serde(default)]
    pub dry_run: bool,
    /// Confirms a creation that fires the one-way tier lock.
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSharedLayerCreateResponse {
    pub layer_id: String,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub selectors: std::collections::BTreeMap<String, String>,
    /// True when no layer was created because the request was a dry run.
    pub dry_run: bool,
    /// True when this layer is the first in the database and fires the tier lock.
    pub fires_tier_lock: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSharedLayerDeleteRequest {
    pub layer: String,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSharedLayerDeleteResponse {
    pub layer_id: String,
    pub tier: String,
    pub dry_run: bool,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// One layer outside the identity tier, as the shared-layer list shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedLayerDto {
    pub layer_id: String,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub selectors: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSharedLayerListResponse {
    pub layers: Vec<SharedLayerDto>,
    /// Existing identities in the reserved ID namespace, which block creation.
    #[serde(default)]
    pub reserved_collisions: Vec<String>,
}

// ---------------------------------------------------------------------------
// Admin API — authority-layer write grant DTOs
// ---------------------------------------------------------------------------

/// A layer write grant on the wire. `grantee_kind` is `identity` or `attribute`.
/// For an identity grant, `grantee_key` is the reserved value `identity` and
/// `grantee_value` is the identity string. For an attribute grant, `grantee_key`
/// is the attribute key (e.g. `groups`) and `grantee_value` is the value to match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerGrantDto {
    pub grant_id: String,
    pub layer_id: String,
    /// What the grant authorizes: `write`, `certify` or `page_publish`.
    #[serde(default = "default_grant_capability")]
    pub capability: String,
    pub grantee_kind: String,
    pub grantee_key: String,
    pub grantee_value: String,
    pub created_at: i64,
    pub created_by: String,
}

/// The default grant capability when a request or record omits it: ordinary
/// write. Keeps older clients and pre-capability grant rows meaning `write`.
fn default_grant_capability() -> String {
    "write".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGrantAddRequest {
    pub layer: String,
    /// What the grant authorizes: `write` (default), `certify` or `page_publish`.
    #[serde(default = "default_grant_capability")]
    pub capability: String,
    pub grantee_kind: String,
    pub grantee_key: String,
    pub grantee_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGrantAddResponse {
    pub grant: LayerGrantDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGrantListRequest {
    pub layer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGrantListResponse {
    pub grants: Vec<LayerGrantDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGrantRevokeRequest {
    pub layer: String,
    /// Which capability grant to revoke: `write` (default), `certify` or `page_publish`.
    #[serde(default = "default_grant_capability")]
    pub capability: String,
    pub grantee_kind: String,
    pub grantee_key: String,
    pub grantee_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGrantRevokeResponse {
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Admin API — OIDC issuer trust config (idp) management DTOs
// ---------------------------------------------------------------------------

/// A principal-type elevation rule on the wire. `principal_type` is the
/// canonical lowercase string (`interactive` / `service` / `admin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdpPrincipalTypeRuleDto {
    pub claim: String,
    pub value: String,
    pub principal_type: String,
}

/// An allow-listed attribute claim on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdpAttributeClaimDto {
    pub claim: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<String>,
}

/// Wire shape for one issuer's trust configuration. `key_source_kind` is
/// `"discovery"` or `"jwks"`; `identity_claim` is `"email"` / `"sub"` /
/// `"preferred_username"`; `algorithms` are the canonical names (`"RS256"`, …).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdpIssuerDto {
    pub issuer: String,
    pub key_source_kind: String,
    pub key_source_url: String,
    #[serde(default)]
    pub audiences: Vec<String>,
    pub audience_required: bool,
    #[serde(default)]
    pub algorithms: Vec<String>,
    pub leeway_secs: u64,
    pub identity_claim: String,
    #[serde(default)]
    pub principal_type_rules: Vec<IdpPrincipalTypeRuleDto>,
    #[serde(default)]
    pub attribute_claims: Vec<IdpAttributeClaimDto>,
    /// Hard maximum accepted token lifetime in seconds; `None` means no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_token_lifetime_secs: Option<u64>,
    /// Validation mode: `"local_jwt"` (default) or `"introspection"`. Omitted on
    /// the wire when local so older peers round-trip unchanged.
    #[serde(default = "default_validation_mode", skip_serializing_if = "is_local_jwt")]
    pub validation_mode: String,
    /// RFC 7662 introspection endpoint URL; empty unless `validation_mode` is
    /// `"introspection"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub introspection_endpoint: String,
    /// Client identifier presented to the introspection endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_client_id: Option<String>,
    /// Name of the environment variable holding the introspection client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_client_secret_env: Option<String>,
    /// Upper bound, in seconds, on caching of introspection responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_cache_max_secs: Option<u64>,
    /// OAuth client id for the browser Authorization Code login flow. Absent
    /// unless browser login is configured for this issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Name of the env var holding the Authorization Code client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_env: Option<String>,
    /// Absolute redirect URL registered at the IdP (the server's `…/ui/callback`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_url: Option<String>,
    /// OAuth scopes requested in the Authorization Code flow; empty uses the
    /// engine default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Recommended bearer token for `elastane login` against this issuer:
    /// `"access"` or `"id"`. `None` leaves the CLI default (`access`). Advertised
    /// by the login-hints endpoint so an opaque-access IdP is zero-config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_bearer_type: Option<String>,
}

/// Public OAuth login metadata for one issuer, returned by the unauthenticated
/// login-hints endpoint. Carries only public client config so `elastane login`
/// can run with no local flags; it never includes a client secret or its env-var
/// name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginHintDto {
    /// The OIDC issuer URL. Its discovery document yields the authorize/token
    /// endpoints.
    pub issuer: String,
    /// The public, PKCE-only OAuth client id registered at the issuer for the CLI.
    pub client_id: String,
    /// Scopes to request; empty leaves the CLI default.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Recommended bearer token: `"access"` (default) or `"id"`.
    pub bearer_type: String,
    /// Recommended token audience/resource, when the deployment sets one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

/// Response of the unauthenticated `GET /login/hints` endpoint: the login-capable
/// issuers a server advertises. Empty when the server configures none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginHintsResponse {
    pub issuers: Vec<LoginHintDto>,
}

/// Default `validation_mode` for a DTO deserialized from a peer that predates
/// introspection support.
fn default_validation_mode() -> String {
    "local_jwt".to_string()
}

/// Whether the mode is the local-JWT default, used to omit it on the wire.
fn is_local_jwt(mode: &str) -> bool {
    mode == "local_jwt"
}

/// Sets (upserts) one issuer's trust configuration. The body is the issuer
/// definition itself, flattened onto the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpSetRequest {
    #[serde(flatten)]
    pub issuer: IdpIssuerDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpSetResponse {
    pub issuer: IdpIssuerDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdpGetRequest {
    pub issuer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpGetResponse {
    pub issuer: IdpIssuerDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpListResponse {
    pub issuers: Vec<IdpIssuerDto>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdpDeleteRequest {
    pub issuer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpDeleteResponse {
    pub deleted: bool,
}

impl From<OidcIssuerRecord> for IdpIssuerDto {
    fn from(r: OidcIssuerRecord) -> Self {
        Self {
            issuer: r.issuer,
            key_source_kind: r.key_source_kind,
            key_source_url: r.key_source_url,
            audiences: r.audiences,
            audience_required: r.audience_required,
            algorithms: r.algorithms,
            leeway_secs: r.leeway_secs,
            identity_claim: r.identity_claim,
            principal_type_rules: r
                .principal_type_rules
                .into_iter()
                .map(|rule| IdpPrincipalTypeRuleDto {
                    claim: rule.claim,
                    value: rule.value,
                    principal_type: rule.principal_type,
                })
                .collect(),
            attribute_claims: r
                .attribute_claims
                .into_iter()
                .map(|c| IdpAttributeClaimDto {
                    claim: c.claim,
                    delimiter: c.delimiter,
                })
                .collect(),
            max_token_lifetime_secs: r.max_token_lifetime_secs,
            validation_mode: r.validation_mode,
            introspection_endpoint: r.introspection_endpoint,
            introspection_client_id: r.introspection_client_id,
            introspection_client_secret_env: r.introspection_client_secret_env,
            introspection_cache_max_secs: r.introspection_cache_max_secs,
            client_id: r.client_id,
            client_secret_env: r.client_secret_env,
            redirect_url: r.redirect_url,
            scopes: r.scopes,
            login_bearer_type: r.login_bearer_type,
        }
    }
}

impl From<IdpIssuerDto> for OidcIssuerRecord {
    fn from(d: IdpIssuerDto) -> Self {
        Self {
            issuer: d.issuer,
            key_source_kind: d.key_source_kind,
            key_source_url: d.key_source_url,
            audiences: d.audiences,
            audience_required: d.audience_required,
            algorithms: d.algorithms,
            leeway_secs: d.leeway_secs,
            identity_claim: d.identity_claim,
            principal_type_rules: d
                .principal_type_rules
                .into_iter()
                .map(|rule| OidcPrincipalTypeRuleRecord {
                    claim: rule.claim,
                    value: rule.value,
                    principal_type: rule.principal_type,
                })
                .collect(),
            attribute_claims: d
                .attribute_claims
                .into_iter()
                .map(|c| OidcAttributeClaimRecord {
                    claim: c.claim,
                    delimiter: c.delimiter,
                })
                .collect(),
            max_token_lifetime_secs: d.max_token_lifetime_secs,
            validation_mode: d.validation_mode,
            introspection_endpoint: d.introspection_endpoint,
            introspection_client_id: d.introspection_client_id,
            introspection_client_secret_env: d.introspection_client_secret_env,
            introspection_cache_max_secs: d.introspection_cache_max_secs,
            client_id: d.client_id,
            client_secret_env: d.client_secret_env,
            redirect_url: d.redirect_url,
            scopes: d.scopes,
            login_bearer_type: d.login_bearer_type,
        }
    }
}

/// Revokes a still-valid token by its `jti`. `expires_at` (epoch seconds) bounds
/// how long the denylist entry is retained; absent, the server defaults it to the
/// issuer's configured maximum lifetime, falling back to a fixed cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminIdpRevokeRequest {
    pub issuer: String,
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpRevokeResponse {
    pub issuer: String,
    pub jti: String,
    pub expires_at: i64,
}

/// Wire shape for one active revocation-denylist entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdpRevocationDto {
    pub issuer: String,
    pub jti: String,
    pub expires_at: i64,
    pub revoked_at: i64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminIdpRevocationsResponse {
    pub revocations: Vec<IdpRevocationDto>,
}

impl From<OidcJtiRevocationRecord> for IdpRevocationDto {
    fn from(r: OidcJtiRevocationRecord) -> Self {
        Self {
            issuer: r.issuer,
            jti: r.jti,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            reason: r.reason,
        }
    }
}

// ---------------------------------------------------------------------------
// Admin API — secret-scan allowlist management DTOs
// ---------------------------------------------------------------------------

/// Wire shape for one allowlist entry. `pattern_kind` is the lowercase string
/// (`"literal"` | `"regex"`) and `scope` is the canonical
/// `instance` / `layer:<id>` / `canonical_id:<id>` form, both round-tripped by
/// the elastane-secret-scanner / elastane-core types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntryDto {
    pub entry_id: String,
    pub rule_id: String,
    pub pattern: String,
    pub pattern_kind: String,
    pub scope: String,
    pub reason: String,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAllowlistAddRequest {
    pub rule_id: String,
    pub pattern: String,
    pub pattern_kind: String,
    pub scope: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAllowlistAddResponse {
    pub entry: AllowlistEntryDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAllowlistRemoveRequest {
    pub entry_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAllowlistRemoveResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAllowlistListResponse {
    pub entries: Vec<AllowlistEntryDto>,
}

/// Body of a single entry in [`AdminAllowlistImportRequest`]. `entry_id`,
/// `created_at_ms` are server-assigned during import; the input shape carries
/// only the operator-supplied fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistEntryInputDto {
    pub rule_id: String,
    pub pattern: String,
    pub pattern_kind: String,
    pub scope: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminAllowlistImportRequest {
    pub entries: Vec<AllowlistEntryInputDto>,
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAllowlistImportResponse {
    pub imported: usize,
    pub replaced: bool,
}

/// Snapshot of the per-instance secret-scan configuration.
///
/// The values reflect what the registry will hand to the next server-startup
/// load; in-flight server processes cache these at startup and require a
/// restart to pick up changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSecretPolicyGetResponse {
    pub policy: String,
    pub scan_on_sync: bool,
    pub context_chars: usize,
}

/// Partial update to the per-instance secret-scan configuration. Each field
/// is optional; absent fields are preserved by the registry's
/// store-with-merge accessors. Sending an empty object is rejected by the
/// server (use `get` to inspect without changing).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminSecretPolicySetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_on_sync: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_chars: Option<usize>,
}

/// Effective configuration after the partial update lands. Mirrors
/// [`AdminSecretPolicyGetResponse`] so callers can confirm the persisted
/// state without a follow-up `get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminSecretPolicySetResponse {
    pub policy: String,
    pub scan_on_sync: bool,
    pub context_chars: usize,
}

/// Snapshot of the per-instance graph-expansion configuration. Because the
/// config is state-preserving, a running server hot-reloads these values on
/// mutation, so the snapshot reflects the live behavior, not a pending restart.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminGraphExpansionGetResponse {
    pub enabled: bool,
    pub decay: f64,
    pub max_per_anchor: usize,
}

/// Partial update to the per-instance graph-expansion configuration. Each field
/// is optional; absent fields are preserved. Sending an empty object is
/// rejected by the server (use `get` to inspect without changing).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGraphExpansionSetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decay: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_per_anchor: Option<usize>,
}

/// Effective configuration after the partial update lands. Mirrors
/// [`AdminGraphExpansionGetResponse`] so callers can confirm the persisted
/// state without a follow-up `get`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminGraphExpansionSetResponse {
    pub enabled: bool,
    pub decay: f64,
    pub max_per_anchor: usize,
}

/// One tier's automatic-materialization setting, reported alongside its
/// consensus threshold so an operator sees both promotion controls together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaterializeTierConfigDto {
    pub tier: String,
    pub auto_materialize: bool,
    pub consensus_threshold: usize,
}

/// Snapshot of every tier's automatic-materialization setting. Because the
/// control is state-preserving, a running server hot-reloads the value on
/// mutation, so this reflects live behavior, not a pending restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminMaterializeConfigGetResponse {
    pub tiers: Vec<MaterializeTierConfigDto>,
}

/// Sets one tier's automatic-materialization control. Both fields are required:
/// the value is a single boolean scoped to a named tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminMaterializeConfigSetRequest {
    pub tier: String,
    pub auto_materialize: bool,
}

/// Effective setting after the update lands. Mirrors the request so callers can
/// confirm the persisted value without a follow-up `get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminMaterializeConfigSetResponse {
    pub tier: String,
    pub auto_materialize: bool,
}

/// Full replacement of the per-instance extraction (LLM) provider
/// configuration. All three fields are required — unlike the partial
/// graph-expansion update, an extraction provider is meaningless without a
/// provider, a model, and the env var naming its API key. Because extraction
/// is state-preserving, a running server hot-reloads the live provider in the
/// same handler that writes this config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminExtractionSetRequest {
    pub provider: String,
    pub model: String,
    pub api_key_env: String,
}

/// Effective extraction configuration after the replacement lands, echoed back
/// so callers can confirm the persisted state without a follow-up read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminExtractionSetResponse {
    pub provider: String,
    pub model: String,
    pub api_key_env: String,
}

/// One orphan-scan candidate carried over the wire. Mirrors
/// `elastane_engine::gc::OrphanCandidate` so the admin endpoint can echo
/// the firing-heuristic inputs without binding clients to the engine crate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanCandidateDto {
    pub canonical_id: String,
    pub namespace_source_dir: String,
    pub namespace_relative_path: String,
    pub node_last_ingested_at_ms: i64,
    pub namespace_high_water_mark_ms: i64,
}

/// Request to scan one layer for orphan candidates and, unless `dry_run` is
/// set, apply the soft-mark to each.
///
/// Two gates apply. When the high-water scan would mark more than the layer's
/// threshold of live nodes, `force = false` makes the server skip those marks
/// and report `would_exceed_threshold`; `force = true` overrides the gate.
/// Pages that their source's listings judged deleted (the presence check) run
/// only when `presence` is true, since a client that cannot read
/// `presence_refusals` must not have pages marked that it never sees. They are
/// marked even when the layer gate refuses, and each source has its own cap.
/// `applied` is true when any mark was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGcScanRequest {
    pub layer_id: LayerId,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub force: bool,
    /// Run the presence check, and report its candidates and refusals in the response. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub presence: bool,
    /// Sources whose per-source cap is overridden, each by its printed form: `@repo/github.com/org/web`,
    /// `@corpus/wiki`, or `confluence:ENG`. `force` covers the layer cap only. It needs `presence`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub force_sources: Vec<String>,
}

/// What an admin retire acts on. A whole source is not a target here: it is bulk, so it runs on the database's host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdminRetireTarget {
    /// Every live section of one ingested page, by page key.
    Page { page_key: String },
    /// Single ingested nodes, by canonical ID.
    Ids { ids: Vec<String> },
}

/// Retires ingested nodes in one layer, on behalf of the verified admin identity.
///
/// A retire soft-marks. `db gc revive`, run on the database's host, undoes it. The call previews unless `confirm` is
/// set, and a missing field never deletes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminRetireRequest {
    pub layer_id: LayerId,
    pub target: AdminRetireTarget,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub confirm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRetireResponse {
    pub layer_id: LayerId,
    /// Whether the nodes were retired. `false` for a preview.
    pub applied: bool,
    /// The live nodes the target names, by canonical ID.
    pub matched_ids: Vec<String>,
    /// Nodes retired by this call. `0` for a preview.
    pub retired_count: usize,
    /// Nodes that had no live copy left at the write. `0` for a preview.
    pub already_retired_count: usize,
    /// The audit actor the retire recorded, such as `retire:alice@corp.com`.
    pub actor: String,
    /// How to undo the retire.
    pub undo: String,
}

/// One chunk of a page that the presence check flags, because its source's listings judged the page absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceCandidateDto {
    pub canonical_id: String,
    /// The source's printed form.
    pub source: String,
    /// The page's path within its source.
    pub path: String,
    /// The start of the run that made the latest absence record.
    pub judged_run_started_at_ms: i64,
}

/// Pages of one source that the presence check found and did not flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceRefusalDto {
    /// The source's printed form.
    pub source: String,
    /// `over_cap`, `full_set` or `unreadable`.
    pub kind: String,
    /// The refusal as one sentence, naming the remedy.
    pub message: String,
    /// The source-relative paths of the withheld pages.
    pub paths: Vec<String>,
    pub live_pages: u64,
    pub cap: u64,
    /// The exact `force_sources` entry that overrides this refusal. `None` when no override exists.
    #[serde(default)]
    pub force_source: Option<String>,
}

/// Result of one orphan-scan invocation. Always carries the full candidate
/// list and threshold inputs so a caller can reason about the gate without a
/// second round-trip; `marked` / `already_retired` are zero unless the
/// server actually applied the soft-mark (`applied == true`).
///
/// The `presence_*` fields are the presence check's. An older server omits
/// them, and a request without `presence` leaves them empty. Either way they
/// read as empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGcScanResponse {
    pub layer_id: LayerId,
    pub total_live_nodes: u64,
    pub ingest_doc_node_count: u64,
    pub candidates: Vec<OrphanCandidateDto>,
    pub threshold_count_cap: u64,
    pub would_exceed_threshold: bool,
    pub marked: u64,
    pub already_retired: u64,
    pub dry_run: bool,
    pub applied: bool,
    /// Chunks of pages judged absent that the scan flags. The layer cap does not gate them.
    #[serde(default)]
    pub presence_candidates: Vec<PresenceCandidateDto>,
    /// Distinct pages in `presence_candidates`.
    #[serde(default)]
    pub presence_page_count: u64,
    /// Pages withheld, by source and reason. Any entry means a CLI exits non-zero.
    #[serde(default)]
    pub presence_refusals: Vec<PresenceRefusalDto>,
}

/// Request to take a hot backup round (full or incremental). The slug is
/// implied by the server's bound database; the round number is assigned by the
/// server, so the body carries no fields today.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminBackupRequest {}

/// One database's outcome within a backup round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbBackupOutcomeDto {
    pub db_name: String,
    /// `"full"` or `"incremental"` — what was actually written this round.
    pub kind: String,
    pub start_epoch: u64,
    pub end_epoch: u64,
    pub size_bytes: u64,
    pub skipped: bool,
}

/// Result of one backup round across every database in the slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminBackupResponse {
    pub round: u64,
    /// `"full"` or `"incremental"` — the round as requested.
    pub kind: String,
    pub created_at_unix: i64,
    pub databases: Vec<DbBackupOutcomeDto>,
}

/// Request to list the rounds in the slug's backup chain. No fields today.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminBackupChainRequest {}

/// One round summarized for the chain listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainRoundDto {
    pub round: u64,
    /// `"full"` or `"incremental"`.
    pub kind: String,
    pub created_at_unix: i64,
    /// Number of databases captured in the round.
    pub databases: u64,
}

/// The slug's backup chain as a list of rounds, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminBackupChainResponse {
    pub source_slug: String,
    pub rounds: Vec<ChainRoundDto>,
}

/// One lineage-detection candidate carried over the wire. Mirrors
/// `elastane_engine::lineage::HeuristicCandidate` and flattens
/// `LineageHeuristicInputs` to top-level fields so clients consume one DTO
/// per candidate without nested re-typing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineageCandidateDto {
    pub orphan_canonical_id: String,
    pub namespace_source_dir: String,
    pub namespace_relative_path: String,
    /// `None` when `method == "no-match"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub successor_canonical_id: Option<String>,
    /// One of `"anchor-stem"`, `"body-similarity"`, `"no-match"`,
    /// `"embedding"`.
    pub method: String,
    pub orphan_section_anchor: String,
    pub orphan_anchor_stem: String,
    pub live_candidates_considered: u64,
    pub anchor_stem_matches: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_similarity_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_similarity_runner_up_score: Option<f64>,
}

/// Request to scan one layer for `SUPERSEDES` lineage candidates and,
/// unless `dry_run` is set, emit the corresponding edges. When the scan
/// would emit more than the layer's flat-count threshold of edges,
/// `force = false` makes the server skip emission and return the candidate
/// list with `applied: false`; `force = true` overrides the gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGcLineageRequest {
    pub layer_id: LayerId,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub force: bool,
}

/// One `(successor, orphan)` pair the apply pass skipped because the
/// successor already carried a `SUPERSEDES` edge to the orphan. Carried in
/// apply responses so dry-run operators can see exactly what was skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedLineageDto {
    pub successor_canonical_id: String,
    pub orphan_canonical_id: String,
}

/// Result of one heuristic-lineage invocation. Always carries the full
/// candidate list and threshold inputs so a caller can reason about the
/// gate without a second round-trip; `edges_emitted` /
/// `orphans_already_linked` / `orphans_no_match` are zero unless the
/// server actually applied the edge-insertion pass (`applied == true`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminGcLineageResponse {
    pub layer_id: LayerId,
    pub total_orphans: u64,
    pub successor_count: u64,
    pub no_match_count: u64,
    pub candidates: Vec<LineageCandidateDto>,
    pub threshold_count_cap: u64,
    pub would_exceed_threshold: bool,
    pub edges_emitted: u64,
    pub orphans_no_match: u64,
    pub orphans_already_linked: u64,
    #[serde(default)]
    pub skipped_already_linked: Vec<SkippedLineageDto>,
    pub dry_run: bool,
    pub applied: bool,
}

/// Request to scan one layer for cross-namespace `SUPERSEDES` candidates
/// using the embedding-similarity pass. Server-mode only — the server
/// returns 503 when no embedding provider is configured. The pass operates
/// on orphans the heuristic could not classify (`method == "no-match"`),
/// keeping its output disjoint from the heuristic pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGcLineageEmbeddingRequest {
    pub layer_id: LayerId,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub force: bool,
    /// Optional override for the cosine-similarity threshold. `None` falls
    /// back to the engine default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similarity_threshold: Option<f64>,
}

/// One embedding-pass candidate carried over the wire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineageEmbeddingCandidateDto {
    pub orphan_canonical_id: String,
    pub namespace_source_dir: String,
    pub namespace_relative_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub successor_canonical_id: Option<String>,
    /// Cosine-similarity score against the chosen successor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similarity_score: Option<f64>,
    /// Runner-up score, when at least two live candidates were scored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_up_score: Option<f64>,
}

/// Result of one embedding-lineage invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdminGcLineageEmbeddingResponse {
    pub layer_id: LayerId,
    pub no_match_orphans_considered: u64,
    pub candidates: Vec<LineageEmbeddingCandidateDto>,
    pub threshold_count_cap: u64,
    pub would_exceed_threshold: bool,
    pub similarity_threshold: f64,
    pub edges_emitted: u64,
    pub orphans_no_match: u64,
    pub orphans_already_linked: u64,
    #[serde(default)]
    pub skipped_already_linked: Vec<SkippedLineageDto>,
    /// Candidates whose orphan or successor changed state between the scan and the apply. No edge was written for
    /// them. An older server sends neither field, which reads as none.
    #[serde(default)]
    pub orphans_stale: u64,
    #[serde(default)]
    pub skipped_stale: Vec<SkippedLineageDto>,
    pub dry_run: bool,
    pub applied: bool,
}

/// Request to drop one or more `SUPERSEDES` lineage edges in `layer_id`.
/// When `to_canonical_id` is absent every outgoing `SUPERSEDES` edge from
/// `from_canonical_id` is dropped; otherwise only the single
/// `from -[:SUPERSEDES]-> to` edge is dropped. Records a timeline entry
/// per drop under the reserved lineage-revert actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGcLineageRevertRequest {
    pub layer_id: LayerId,
    pub from_canonical_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_canonical_id: Option<String>,
}

/// One edge dropped by an [`AdminGcLineageRevertRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedLineageEdgeDto {
    pub from_canonical_id: String,
    pub to_canonical_id: String,
}

/// Lists the source listings a layer holds, so an operator can find one to drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGcListingsListRequest {
    pub layer_id: LayerId,
}

/// One source listing a layer holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminListingDto {
    pub run_uuid: String,
    pub source: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<GitLineageDto>,
    /// Whether the listing protects the pages it lists. A released one is kept only as history.
    pub protecting: bool,
    /// Whether the listing is the default branch's, which no merge or eviction releases.
    pub pinned: bool,
    pub entries: u64,
    pub completed_at_ms: i64,
    /// Why the listing's completion judged fewer paths than the rules name, when a budget cut it short.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judgment_skipped: Option<String>,
}

/// A scope whose protecting set is over its limit. GC flags nothing in it until a listing is dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminFullScopeDto {
    pub source: String,
    pub scope: String,
}

/// The listings of a layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGcListingsListResponse {
    pub layer_id: LayerId,
    pub listings: Vec<AdminListingDto>,
    #[serde(default)]
    pub full_scopes: Vec<AdminFullScopeDto>,
}

/// Drops one source listing, which releases the protection it gave. A bounded single-record write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGcListingsDropRequest {
    pub layer_id: LayerId,
    pub run_uuid: String,
}

/// Result of a listing drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGcListingsDropResponse {
    pub layer_id: LayerId,
    pub dropped: Option<AdminListingDto>,
}

/// Result of a lineage-revert invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGcLineageRevertResponse {
    pub layer_id: LayerId,
    pub edges_dropped: u64,
    pub not_found: u64,
    pub dropped: Vec<DroppedLineageEdgeDto>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer_info_dto_omits_parent_when_none() {
        let dto = LayerInfoDto {
            layer_id: LayerId::new("alice").unwrap(),
            name: "Alice".to_string(),
            tier: "user".to_string(),
            priority: 0,
            selectors: BTreeMap::new(),
            writable: false,
            parent_layer_id: None,
        };

        let json = serde_json::to_string(&dto).unwrap();
        assert!(
            !json.contains("parent_layer_id"),
            "expected parent_layer_id to be omitted when None, got {json}"
        );
    }

    #[test]
    fn layer_info_dto_serializes_parent_when_some() {
        let dto = LayerInfoDto {
            layer_id: LayerId::new("alice").unwrap(),
            name: "Alice".to_string(),
            tier: "user".to_string(),
            priority: 0,
            selectors: BTreeMap::new(),
            writable: false,
            parent_layer_id: Some(LayerId::new("shared").unwrap()),
        };

        let json = serde_json::to_string(&dto).unwrap();
        assert!(json.contains("\"parent_layer_id\":\"shared\""), "got {json}");

        let round_trip: LayerInfoDto = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, dto);
    }

    #[test]
    fn layer_info_dto_accepts_missing_parent_for_back_compat() {
        let json = r#"{
            "layer_id": "alice",
            "name": "Alice",
            "tier": "user",
            "priority": 0,
            "selectors": {},
            "writable": false
        }"#;

        let dto: LayerInfoDto = serde_json::from_str(json).unwrap();
        assert_eq!(dto.parent_layer_id, None);
        assert_eq!(dto.name, "Alice");
    }

    #[test]
    fn graph_aggregate_request_defaults_direction_and_omits_relation() {
        // A bare request (no relation, no direction) deserializes to the `--all`,
        // inbound default; serializing back omits the None relation.
        let json = r#"{ "limit": 50 }"#;
        let req: GraphAggregateRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.relation, None);
        assert_eq!(req.direction, AggregateDirectionDto::In);

        let round_trip = serde_json::to_string(&req).unwrap();
        assert!(!round_trip.contains("relation"), "None relation omitted: {round_trip}");
        assert!(round_trip.contains("\"direction\":\"in\""), "got {round_trip}");
    }

    #[test]
    fn ingestion_run_meta_validates_well_formed_block() {
        let meta = IngestionRunMeta {
            run_uuid: "00000000-0000-0000-0000-000000000000".to_string(),
            source_repo_revision: None,
            argv: vec!["--directory".to_string(), "docs".to_string()],
        };
        assert!(meta.validate().is_ok());
    }

    #[test]
    fn ingestion_run_meta_accepts_empty_argv() {
        let meta = IngestionRunMeta {
            run_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            source_repo_revision: None,
            argv: vec![],
        };
        assert!(meta.validate().is_ok());
    }

    #[test]
    fn ingestion_run_meta_rejects_non_uuid_run_uuid() {
        let meta = IngestionRunMeta {
            run_uuid: "not-a-uuid".to_string(),
            source_repo_revision: None,
            argv: vec![],
        };
        let err = meta.validate().unwrap_err();
        assert!(err.contains("run_uuid"), "expected error to name run_uuid, got: {err}");
    }

    #[test]
    fn ingestion_run_meta_accepts_argv_at_cap() {
        let meta = IngestionRunMeta {
            run_uuid: "00000000-0000-0000-0000-000000000001".to_string(),
            source_repo_revision: None,
            argv: vec!["x".repeat(INGESTION_RUN_ARGV_ELEMENT_MAX_BYTES)],
        };
        assert!(meta.validate().is_ok());
    }

    #[test]
    fn ingestion_run_meta_rejects_argv_over_cap() {
        let meta = IngestionRunMeta {
            run_uuid: "00000000-0000-0000-0000-000000000002".to_string(),
            source_repo_revision: None,
            argv: vec!["x".repeat(INGESTION_RUN_ARGV_ELEMENT_MAX_BYTES + 1)],
        };
        let err = meta.validate().unwrap_err();
        assert!(
            err.contains("argv[0]"),
            "expected error to name the offending argv index, got: {err}"
        );
    }

    fn secret_exception(source: &str) -> IngestionRunException {
        IngestionRunException {
            kind: "secret_rejected".to_string(),
            source: Some(source.to_string()),
            rule_id: Some("aws-access-key-id".to_string()),
            offset: Some(42),
            context: Some("AWS_KEY = '[...]'".to_string()),
            remediation: Some("verify the source or allowlist a false positive".to_string()),
        }
    }

    #[test]
    fn run_report_round_trips_through_json() {
        let mut report = IngestionRunReport {
            created: 3,
            updated: 1,
            unchanged: 5,
            ..IngestionRunReport::default()
        };
        report.push_exception(secret_exception("item[0]"));

        let json = serde_json::to_string(&report).unwrap();
        let round_trip: IngestionRunReport = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, report);
        assert!(
            !json.contains("[...]") || !json.contains("AKIA"),
            "elided context must not carry matched bytes: {json}"
        );
    }

    #[test]
    fn run_report_defaults_fill_missing_fields() {
        // A report persisted before a field existed (or an empty node) still
        // deserializes, defaulting every absent field.
        let report: IngestionRunReport = serde_json::from_str("{}").unwrap();
        assert_eq!(report, IngestionRunReport::default());
        assert_eq!(report.total_exceptions, 0);
        assert!(!report.exceptions_truncated);
    }

    #[test]
    fn run_report_merge_adds_counts_and_appends_exceptions() {
        let mut base = IngestionRunReport {
            created: 2,
            updated: 1,
            unchanged: 0,
            ..IngestionRunReport::default()
        };
        base.push_exception(secret_exception("item[0]"));

        let mut next = IngestionRunReport {
            created: 1,
            updated: 0,
            unchanged: 4,
            ..IngestionRunReport::default()
        };
        next.push_exception(secret_exception("item[1]"));

        base.merge(next);

        assert_eq!(base.created, 3);
        assert_eq!(base.updated, 1);
        assert_eq!(base.unchanged, 4);
        assert_eq!(base.exceptions.len(), 2);
        assert_eq!(base.total_exceptions, 2);
        assert!(!base.exceptions_truncated);
    }

    #[test]
    fn run_report_caps_exception_list_but_keeps_total() {
        let mut report = IngestionRunReport::default();
        let overflow = MAX_RUN_REPORT_EXCEPTIONS + 10;
        for i in 0..overflow {
            report.push_exception(secret_exception(&format!("item[{i}]")));
        }
        assert_eq!(report.exceptions.len(), MAX_RUN_REPORT_EXCEPTIONS);
        assert_eq!(report.total_exceptions, overflow as u64);
        assert!(report.exceptions_truncated);
    }

    #[test]
    fn run_report_merge_propagates_truncation_flag() {
        let mut base = IngestionRunReport::default();
        let mut truncated = IngestionRunReport::default();
        for i in 0..(MAX_RUN_REPORT_EXCEPTIONS + 1) {
            truncated.push_exception(secret_exception(&format!("item[{i}]")));
        }
        assert!(truncated.exceptions_truncated);
        let total = truncated.total_exceptions;

        base.merge(truncated);
        assert!(base.exceptions_truncated);
        assert_eq!(base.total_exceptions, total);
        assert_eq!(base.exceptions.len(), MAX_RUN_REPORT_EXCEPTIONS);
    }

    #[test]
    fn login_hints_response_round_trips() {
        let resp = LoginHintsResponse {
            issuers: vec![LoginHintDto {
                issuer: "https://idp.corp".to_string(),
                client_id: "elastane-cli".to_string(),
                scopes: vec!["openid".to_string(), "email".to_string()],
                bearer_type: "id".to_string(),
                audience: Some("https://elastane.corp/api".to_string()),
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let round_trip: LoginHintsResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, resp);
    }

    #[test]
    fn login_hint_omits_absent_audience_and_scopes() {
        let hint = LoginHintDto {
            issuer: "https://idp.corp".to_string(),
            client_id: "elastane-cli".to_string(),
            scopes: Vec::new(),
            bearer_type: "access".to_string(),
            audience: None,
        };
        let json = serde_json::to_string(&hint).unwrap();
        assert!(!json.contains("audience"), "audience should be omitted, got {json}");
        assert!(!json.contains("scopes"), "empty scopes should be omitted, got {json}");
    }

    #[test]
    fn idp_issuer_dto_round_trips_login_bearer_type() {
        let dto = IdpIssuerDto {
            issuer: "https://idp.corp".to_string(),
            key_source_kind: "discovery".to_string(),
            key_source_url: "https://idp.corp/.well-known/openid-configuration".to_string(),
            audiences: Vec::new(),
            audience_required: false,
            algorithms: vec!["RS256".to_string()],
            leeway_secs: 60,
            identity_claim: "email".to_string(),
            principal_type_rules: Vec::new(),
            attribute_claims: Vec::new(),
            max_token_lifetime_secs: None,
            validation_mode: "local_jwt".to_string(),
            introspection_endpoint: String::new(),
            introspection_client_id: None,
            introspection_client_secret_env: None,
            introspection_cache_max_secs: None,
            client_id: Some("elastane-cli".to_string()),
            client_secret_env: None,
            redirect_url: None,
            scopes: Vec::new(),
            login_bearer_type: Some("id".to_string()),
        };
        let json = serde_json::to_string(&dto).unwrap();
        assert!(json.contains("\"login_bearer_type\":\"id\""), "got {json}");
        let round_trip: IdpIssuerDto = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, dto);
    }

    #[test]
    fn update_request_without_content_or_revision_still_parses() {
        // An older client sends content and no revision, and a metadata-only update sends neither
        // content nor a removal list.
        let old: MemoryUpdateRequest =
            serde_json::from_str(r#"{"canonical_id":"a","content":"x","actor":"me"}"#).unwrap();
        assert_eq!(old.content.as_deref(), Some("x"));
        assert_eq!(old.write_revision, 0);
        let meta_only: MemoryUpdateRequest =
            serde_json::from_str(r#"{"canonical_id":"a","actor":"me","metadata":{"k":1}}"#).unwrap();
        assert_eq!(meta_only.content, None);
        assert_eq!(meta_only.remove_metadata, None);
    }

    #[test]
    fn new_request_fields_are_omitted_when_unset_and_sent_when_set() {
        let mut request = MemoryUpdateRequest::new("a", "me");
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["write_revision"], serde_json::json!(WRITE_REVISION));
        for absent in ["content", "remove_metadata", "layer_id", "metadata"] {
            assert!(json.get(absent).is_none(), "{absent}");
        }
        request.remove_metadata = Some(vec!["k".to_owned()]);
        request.layer_id = Some(LayerId::new("shared").unwrap());
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["remove_metadata"], serde_json::json!(["k"]));
        assert_eq!(json["layer_id"], serde_json::json!("shared"));
    }

    #[test]
    fn a_batch_without_routing_never_serializes_the_field() {
        let mut request = MemoryAddBatchRequest {
            items: vec![],
            ingestion_run: None,
            dry_run: false,
            write_revision: None,
            routing: None,
            tip: None,
            doc_files: vec![],
            form_migration: None,
        };
        let json = serde_json::to_value(&request).unwrap();
        assert!(json.get("routing").is_none(), "{json}");
        assert!(json.get("tip").is_none(), "{json}");
        assert!(json.get("doc_files").is_none(), "{json}");
        assert!(json.get("form_migration").is_none(), "{json}");

        request.routing = Some(RoutingInput {
            source: RouteSourceDto::Branch {
                name: "main".to_owned(),
            },
            default_branch: None,
            write_target: BTreeMap::new(),
            target_layer_id: LayerId::new("shared").unwrap(),
        });
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["routing"]["source"]["kind"], "branch");
        assert_eq!(json["routing"]["source"]["name"], "main");
        assert!(json["routing"].get("default_branch").is_none(), "{json}");
        assert!(json["routing"].get("write_target").is_none(), "{json}");
        let back: MemoryAddBatchRequest = serde_json::from_value(json).unwrap();
        assert_eq!(back, request);
    }

    #[test]
    fn a_form_migration_rides_the_batch_and_refuses_unknown_fields() {
        let page = |namespace: &str, name: &str| DocPageKey {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        };
        let request = MemoryAddBatchRequest {
            items: vec![],
            ingestion_run: None,
            dry_run: false,
            write_revision: None,
            routing: None,
            tip: None,
            doc_files: vec![],
            form_migration: Some(FormMigrationRequest {
                files: vec![MigratedFile {
                    own: page("@repo/github.com/o/r", "docs/a.md"),
                    legacy: Some(page("docs", "a.md")),
                    path: None,
                }],
                claimed: vec![],
                source_system: None,
            }),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["form_migration"]["files"][0]["legacy"]["namespace"], "docs");
        let back: MemoryAddBatchRequest = serde_json::from_value(json).unwrap();
        assert_eq!(back, request);

        let bad = serde_json::json!({ "items": [], "form_migration": { "files": [], "extra": 1 } });
        assert!(serde_json::from_value::<MemoryAddBatchRequest>(bad).is_err());
    }

    #[test]
    fn the_narrow_form_migration_shape_serializes_as_it_always_did() {
        // A server without the widened shape refuses unknown fields, so the narrow shape must carry none of them.
        let page = |namespace: &str, name: &str| DocPageKey {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        };
        let request = FormMigrationRequest {
            files: vec![MigratedFile {
                own: page("@repo/r", "a.md"),
                legacy: Some(page("docs", "a.md")),
                path: None,
            }],
            claimed: vec![],
            source_system: None,
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({
                "files": [{
                    "own": { "namespace": "@repo/r", "name": "a.md" },
                    "legacy": { "namespace": "docs", "name": "a.md" },
                }],
            })
        );
        let wide = FormMigrationRequest {
            files: vec![MigratedFile {
                own: page("wiki", "P-1"),
                legacy: None,
                path: Some(page("docs", "a.md")),
            }],
            claimed: vec![page("wiki", "P-1")],
            source_system: Some("wiki".to_owned()),
        };
        let json = serde_json::to_value(&wide).unwrap();
        assert!(json["files"][0].get("legacy").is_none(), "{json}");
        assert_eq!(serde_json::from_value::<FormMigrationRequest>(json).unwrap(), wide);
        // A narrow request from an older client reads with the new fields defaulted.
        let old = serde_json::json!({
            "files": [{
                "own": { "namespace": "@repo/r", "name": "a.md" },
                "legacy": { "namespace": "docs", "name": "a.md" },
            }],
        });
        assert_eq!(serde_json::from_value::<FormMigrationRequest>(old).unwrap(), request);
    }

    #[test]
    fn the_resolve_response_reads_a_missing_capability_as_false() {
        let response = serde_json::json!({
            "layer_id": "alice",
            "tier": "user",
            "authorization": { "basis": "own-layer" },
        });
        let parsed: RouteResolveResponse = serde_json::from_value(response).unwrap();
        assert!(!parsed.repo_scoped_doc_ids);
        assert!(!parsed.scans_cites);
        assert!(!parsed.retires_identity_forms);
        let with: RouteResolveResponse = serde_json::from_value(serde_json::json!({
            "layer_id": "alice",
            "tier": "user",
            "authorization": { "basis": "own-layer" },
            "repo_scoped_doc_ids": true,
            "scans_cites": true,
            "retires_identity_forms": true,
        }))
        .unwrap();
        assert!(with.repo_scoped_doc_ids);
        assert!(with.scans_cites);
        assert!(with.retires_identity_forms);
    }

    #[test]
    fn a_server_that_does_not_say_it_writes_coordinates_is_taken_not_to() {
        let base = serde_json::json!({
            "layer_id": "alice", "tier": "user", "authorization": { "basis": "own-layer" }
        });
        let absent: RouteResolveResponse = serde_json::from_value(base.clone()).unwrap();
        assert!(!absent.source_coordinates);
        let mut with = base;
        with["source_coordinates"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<RouteResolveResponse>(with)
                .unwrap()
                .source_coordinates
        );
    }

    #[test]
    fn a_server_that_does_not_say_it_takes_listings_is_taken_not_to() {
        let base = serde_json::json!({
            "layer_id": "alice", "tier": "user", "authorization": { "basis": "own-layer" }
        });
        let absent: RouteResolveResponse = serde_json::from_value(base.clone()).unwrap();
        assert!(!absent.source_listings);
        let mut with = base;
        with["source_listings"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<RouteResolveResponse>(with)
                .unwrap()
                .source_listings
        );
    }

    #[test]
    fn a_server_that_does_not_say_it_keeps_listing_history_is_taken_not_to() {
        let base = serde_json::json!({
            "layer_id": "alice", "tier": "user", "authorization": { "basis": "own-layer" },
            "source_listings": true
        });
        let absent: RouteResolveResponse = serde_json::from_value(base.clone()).unwrap();
        assert!(absent.source_listings && !absent.listing_history);
        let mut with = base;
        with["listing_history"] = serde_json::json!(true);
        assert!(
            serde_json::from_value::<RouteResolveResponse>(with)
                .unwrap()
                .listing_history
        );
    }

    #[test]
    fn history_fields_are_omitted_when_absent_and_refused_when_unknown() {
        let routing = serde_json::json!({
            "source": { "kind": "not-a-git-source" },
            "target_layer_id": "alice"
        });
        // An older client sends no history query, and an older server answers with none.
        let plain: ListingRunStartRequest =
            serde_json::from_value(serde_json::json!({ "run_uuid": "u", "routing": routing })).unwrap();
        assert!(plain.history.is_none());
        assert!(serde_json::to_value(&plain).unwrap().get("history").is_none());
        let answer: ListingRunStartResponse =
            serde_json::from_value(serde_json::json!({ "started_at_ms": 5 })).unwrap();
        assert!(answer.history.is_none());

        let query = serde_json::json!({
            "run_uuid": "u", "routing": routing,
            "history": { "source": "@repo/x", "scope": "", "lineage": { "remote": "r", "branch": "main" } }
        });
        assert!(
            serde_json::from_value::<ListingRunStartRequest>(query)
                .unwrap()
                .history
                .is_some()
        );

        let facts = serde_json::json!({ "lineage": { "remote": "r", "branch": "main" }, "extra": 1 });
        assert!(serde_json::from_value::<ListingGitFacts>(facts).is_err());
        let bare = serde_json::json!({ "lineage": { "remote": "r", "branch": "main" } });
        let parsed: ListingGitFacts = serde_json::from_value(bare).unwrap();
        assert!(parsed.ancestors.is_empty() && parsed.closeouts.is_empty());

        // Answers accept fields a newer server adds.
        let newer = serde_json::json!({ "retained": [], "rename_candidates": [], "added_later": 1 });
        assert!(serde_json::from_value::<ListingHistoryDto>(newer).is_ok());
    }

    #[test]
    fn listing_requests_refuse_unknown_fields_and_omit_absent_ones() {
        let routing = serde_json::json!({
            "source": { "kind": "not-a-git-source" },
            "target_layer_id": "alice"
        });
        let start = serde_json::json!({ "run_uuid": "u", "routing": routing, "extra": 1 });
        assert!(serde_json::from_value::<ListingRunStartRequest>(start).is_err());
        let page = serde_json::json!({
            "run_uuid": "u", "routing": routing, "page": 0,
            "entries": [{ "path": "a.md" }]
        });
        let parsed: ListingCompleteRequest = serde_json::from_value(page).unwrap();
        assert_eq!(parsed.entries[0].tracked, None);
        assert!(parsed.completion.is_none());
        let json = serde_json::to_value(&parsed).unwrap();
        assert!(json.get("completion").is_none());
        assert!(json["entries"][0].get("tracked").is_none());
    }

    #[test]
    fn coordinates_ride_outside_metadata_and_are_omitted_when_absent() {
        let item = |coordinates: Option<SourceCoordinates>| MemoryAddRequest {
            content: "c".to_owned(),
            canonical_id: None,
            layer_id: None,
            actor: "a".to_owned(),
            memory_type: None,
            metadata: None,
            infer: None,
            decree_strength: None,
            write_revision: None,
            coordinates,
        };
        // A client that has none sends no field, so a server that predates it never sees one.
        assert!(serde_json::to_value(item(None)).unwrap().get("coordinates").is_none());

        let coordinates = SourceCoordinates {
            source: "@repo/github.com/o/r".to_owned(),
            path: "docs/a.md".to_owned(),
            base_url: None,
        };
        let json = serde_json::to_value(item(Some(coordinates.clone()))).unwrap();
        assert_eq!(json["coordinates"]["path"], "docs/a.md");
        assert!(json["coordinates"].get("base_url").is_none(), "{json}");
        assert_eq!(
            serde_json::from_value::<MemoryAddRequest>(json).unwrap().coordinates,
            Some(coordinates)
        );

        let bad = serde_json::json!({ "source": "s", "path": "p", "extra": 1 });
        assert!(serde_json::from_value::<SourceCoordinates>(bad).is_err());
    }

    #[test]
    fn route_requests_reject_unknown_fields_and_responses_accept_them() {
        let bad = serde_json::json!({ "source": { "kind": "detached" }, "extra": 1 });
        assert!(serde_json::from_value::<RouteResolveRequest>(bad).is_err());
        for bad_source in [
            serde_json::json!({ "kind": "branch", "name": "x", "extra": 1 }),
            serde_json::json!({ "kind": "detached", "extra": 1 }),
            serde_json::json!({ "kind": "detached", "name": "x" }),
            serde_json::json!({ "kind": "branch" }),
            serde_json::json!({ "kind": "target-tier", "tier": "t", "name": "x" }),
            serde_json::json!({ "kind": "bogus" }),
        ] {
            assert!(
                serde_json::from_value::<RouteSourceDto>(bad_source.clone()).is_err(),
                "{bad_source}"
            );
            assert!(
                serde_json::from_value::<RouteResolveRequest>(serde_json::json!({ "source": bad_source })).is_err()
            );
        }
        let good: RouteSourceDto =
            serde_json::from_value(serde_json::json!({ "kind": "target-tier", "tier": "t" })).unwrap();
        assert_eq!(good, RouteSourceDto::TargetTier { tier: "t".to_owned() });

        let response = serde_json::json!({
            "layer_id": "shared",
            "tier": "project",
            "authorization": { "basis": "service-only", "future": true },
            "catch_up": { "tips": [] }
        });
        let parsed: RouteResolveResponse = serde_json::from_value(response).unwrap();
        assert_eq!(parsed.authorization.basis, "service-only");
        assert!(parsed.rule.is_none());
        assert!(!parsed.identity_target, "an absent field reads as a shared target");
    }

    #[test]
    fn catch_up_records_round_trip_and_the_request_forms_reject_unknown_fields() {
        let query = CatchUpQuery {
            repo: Some("github.com/o/r".to_owned()),
            doc_keys: vec!["docs".to_owned()],
        };
        let request = RouteResolveRequest {
            source: RouteSourceDto::Detached,
            default_branch: None,
            write_target: BTreeMap::from([("project".to_owned(), "web".to_owned())]),
            catch_up: Some(query),
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["write_target"]["project"], "web");
        assert_eq!(serde_json::from_value::<RouteResolveRequest>(json).unwrap(), request);
        // A caller that wants no records sends no field.
        let bare = serde_json::to_value(RouteResolveRequest {
            catch_up: None,
            ..request.clone()
        })
        .unwrap();
        assert!(bare.get("catch_up").is_none(), "{bare}");

        assert!(serde_json::from_value::<CatchUpQuery>(serde_json::json!({ "repo": "r", "extra": 1 })).is_err());
        assert!(serde_json::from_value::<TipAdd>(serde_json::json!({ "repo": "r", "sha": "s", "extra": 1 })).is_err());
        let file = serde_json::json!({
            "key": "k", "relative_path": "p", "content_hash": "h", "first_item": 0, "item_count": 1, "extra": 1
        });
        assert!(serde_json::from_value::<DocFileDone>(file).is_err());

        // The response is read leniently. An empty known-missing list is not sent, and a missing one reads as empty.
        let state: CatchUpState = serde_json::from_value(serde_json::json!({
            "tips": [{ "sha": "abc", "future": 1 }],
            "doc_skip": { "docs": { "a.md": "h" } },
            "later": true
        }))
        .unwrap();
        assert!(state.tips[0].known_missing.is_empty());
        assert_eq!(state.doc_skip["docs"]["a.md"], "h");
        assert!(state.doc_skip_forms.is_empty(), "an older server sends no forms");
        let formed: CatchUpState = serde_json::from_value(serde_json::json!({
            "doc_skip": { "wiki": { "a.md": "h" } },
            "doc_skip_forms": { "wiki": { "a.md": "@repo/github.com/o/r" } },
        }))
        .unwrap();
        assert_eq!(formed.doc_skip_forms["wiki"]["a.md"], "@repo/github.com/o/r");
        let tip = serde_json::to_value(&state.tips[0]).unwrap();
        assert!(tip.get("known_missing").is_none(), "{tip}");
    }

    #[test]
    fn a_serialized_update_always_carries_the_write_revision() {
        // Built the way every client builds one, with or without other fields.
        let bare = serde_json::to_value(MemoryUpdateRequest::new("a", "me")).unwrap();
        assert_eq!(bare["write_revision"], serde_json::json!(WRITE_REVISION));
        let filled = serde_json::to_value(MemoryUpdateRequest {
            content: Some("x".to_owned()),
            remove_metadata: Some(vec!["k".to_owned()]),
            ..MemoryUpdateRequest::new("a", "me")
        })
        .unwrap();
        assert_eq!(filled["write_revision"], serde_json::json!(WRITE_REVISION));
        const { assert!(WRITE_REVISION > 0, "a zero revision would read as an old client") };
    }

    #[test]
    fn responses_ignore_fields_they_do_not_know() {
        // A newer server may add response fields. Clients from this release on ignore them instead
        // of failing the whole call.
        let update: MemoryUpdateResponse =
            serde_json::from_str(r#"{"canonical_id":"a","layer_id":"shared","holder_layers":["shared"],"future":1}"#)
                .unwrap();
        assert_eq!(update.canonical_id, "a");
        let delete: MemoryDeleteResponse = serde_json::from_str(r#"{"deleted":true,"future":{"x":1}}"#).unwrap();
        assert!(delete.deleted);
        let extract: MemoryExtractResponse = serde_json::from_str(
            r#"{"canonical_id":"a","content":"c","source_layer":"s","properties":{},"future":[]}"#,
        )
        .unwrap();
        assert_eq!(extract.content, "c");
        let clear: ClearDecreeResponse =
            serde_json::from_str(r#"{"canonical_id":"a","layer_id":"s","previous_strength":"binding","future":0}"#)
                .unwrap();
        assert_eq!(clear.previous_strength, "binding");
        // Requests still refuse them.
        assert!(
            serde_json::from_str::<MemoryUpdateRequest>(r#"{"canonical_id":"a","actor":"me","future":1}"#).is_err()
        );
    }

    #[test]
    fn search_responses_ignore_fields_they_do_not_know() {
        // A later release may add a hit field. A bridge from this release reads past it.
        let hit = r#"{"canonical_id":"a","node_id":1,"score":0.5,"label":"Memory","properties":{},
            "source_layer":"s","source_priority":1,"future":true}"#;
        let ranked: RankedHitDto = serde_json::from_str(hit).unwrap();
        assert_eq!(ranked.canonical_id.as_deref(), Some("a"));
        let body = format!(r#"{{"hits":[{hit}],"future":[1]}}"#);
        let response: MemorySearchResponse = serde_json::from_str(&body).unwrap();
        assert_eq!(response.hits.len(), 1);
    }

    #[test]
    fn page_requests_refuse_unknown_fields_and_responses_accept_them() {
        assert!(serde_json::from_str::<PageListRequest>(r#"{"future":1}"#).is_err());
        assert!(serde_json::from_str::<PageGetRequest>(r#"{"target":"t","future":1}"#).is_err());
        let list: PageListRequest = serde_json::from_str(r#"{"layer_id":"shared","after":"k","limit":5}"#).unwrap();
        assert_eq!(list.limit, Some(5));
        let get: PageGetRequest = serde_json::from_str(r#"{"target":"t","anchor":"a"}"#).unwrap();
        assert_eq!(get.anchor.as_deref(), Some("a"));

        let listing: PageListResponse = serde_json::from_str(
            r#"{"pages":[{"page_key":"k","chosen_layer":"s","chosen_by":"priority","holders":[],
                "section_count":1,"future":1}],"future":2}"#,
        )
        .unwrap();
        assert_eq!(listing.pages[0].section_count, 1);
        assert_eq!(listing.next_after, None);
        let view: PageGetResponse = serde_json::from_str(
            r#"{"page_key":"k","chosen_layer":"s","chosen_by":"decree","holders":[{"layer":"s","live_sections":1}],
                "sections":[{"anchor":"a","heading_path":["A"],"text":"t","chunks":[],"future":1}],
                "section_count":1,"future":2}"#,
        )
        .unwrap();
        assert_eq!(view.sections[0].heading_path, vec!["A".to_owned()]);
        assert!(view.hidden_decrees.is_empty());
        // A reply from a server that predates the token, the frontmatter and the writable mark still reads.
        assert_eq!(view.version, None);
        assert_eq!(view.page_frontmatter, None);
        assert!(!view.holders[0].writable);
        // A reply from a server that predates citation resolution has none, and a newer reply's extra fields are
        // ignored.
        assert!(view.sections[0].citations.is_empty());
        let view: PageGetResponse = serde_json::from_str(
            r#"{"page_key":"k","chosen_layer":"s","chosen_by":"decree","holders":[],
                "sections":[{"anchor":"a","heading_path":[],"text":"t","chunks":[],
                  "citations":[{"raw":"r","status":"missing","future":1}]}],
                "section_count":1}"#,
        )
        .unwrap();
        assert_eq!(view.sections[0].citations[0].status, "missing");
        assert_eq!(view.sections[0].citations[0].target, None);
    }

    #[test]
    fn page_write_requests_refuse_unknown_fields_and_responses_accept_them() {
        let put: PagePutRequest =
            serde_json::from_str(r#"{"slug":"s","markdown":"Some text","expected_version":"absent"}"#).unwrap();
        assert_eq!(put.expected_version, "absent");
        assert!(
            serde_json::from_str::<PagePutRequest>(
                r#"{"slug":"s","markdown":"x","expected_version":"absent","layer_id":"shared"}"#
            )
            .is_err(),
            "a page write takes no target layer"
        );
        assert!(serde_json::from_str::<PagePutRequest>(r#"{"slug":"s","markdown":"x"}"#).is_err());
        assert!(
            serde_json::from_str::<PageDeleteRequest>(r#"{"slug":"s","expected_version":"v1:a","actor":"me"}"#)
                .is_err()
        );
        let reply: PagePutResponse = serde_json::from_str(
            r#"{"page_key":"wiki:page:s","layer":"alice","version":"v1:a","status":"written",
                "holders":[{"layer":"alice","live_sections":1,"writable":true}],"future":1}"#,
        )
        .unwrap();
        assert!(reply.holders[0].writable);
        assert_eq!(reply.chosen_layer, None);
        let reply: PageDeleteResponse = serde_json::from_str(
            r#"{"page_key":"wiki:page:s","layer":"alice","version":"absent","status":"deleted","holders":[],"future":1}"#,
        )
        .unwrap();
        assert_eq!(reply.sections_retired, 0);
    }

    #[test]
    fn rename_and_restore_requests_refuse_unknown_fields_and_the_reply_accepts_them() {
        let rename: PageRenameRequest =
            serde_json::from_str(r#"{"old_slug":"a","new_slug":"b","expected_version":"v1:a"}"#).unwrap();
        assert_eq!(rename.new_slug, "b");
        assert_eq!(rename.layer_id, None);
        for body in [
            r#"{"old_slug":"a","new_slug":"b","expected_version":"v1:a","actor":"me"}"#,
            r#"{"old_slug":"a","new_slug":"b"}"#,
            r#"{"old_slug":"a","expected_version":"v1:a"}"#,
        ] {
            assert!(serde_json::from_str::<PageRenameRequest>(body).is_err(), "{body}");
        }
        let restore: PageRestoreRequest =
            serde_json::from_str(r#"{"slug":"a","to_version":"v1:a","expected_version":"absent"}"#).unwrap();
        assert_eq!(restore.to_version, "v1:a");
        for body in [
            r#"{"slug":"a","to_version":"v1:a","expected_version":"absent","actor":"me"}"#,
            r#"{"slug":"a","expected_version":"absent"}"#,
            r#"{"slug":"a","to_version":"v1:a"}"#,
        ] {
            assert!(serde_json::from_str::<PageRestoreRequest>(body).is_err(), "{body}");
        }
        // Each names a layer by `layer_id`, as `page_get` does, and leaves it out of the wire form when absent.
        let rename: PageRenameRequest =
            serde_json::from_str(r#"{"old_slug":"a","new_slug":"b","expected_version":"v1:a","layer_id":"shared"}"#)
                .unwrap();
        assert_eq!(rename.layer_id, Some(LayerId::new("shared").unwrap()));
        let restore: PageRestoreRequest =
            serde_json::from_str(r#"{"slug":"a","to_version":"v1:a","expected_version":"absent","layer_id":"shared"}"#)
                .unwrap();
        assert_eq!(restore.layer_id, Some(LayerId::new("shared").unwrap()));
        let delete: PageDeleteRequest =
            serde_json::from_str(r#"{"slug":"a","expected_version":"v1:a","layer_id":"shared"}"#).unwrap();
        assert_eq!(delete.layer_id, Some(LayerId::new("shared").unwrap()));
        let without = PageDeleteRequest {
            slug: "a".to_owned(),
            expected_version: "v1:a".to_owned(),
            layer_id: None,
        };
        assert!(!serde_json::to_string(&without).unwrap().contains("layer_id"));
        let reply: PageRenameResponse = serde_json::from_str(
            r#"{"page_key":"wiki:page:b","old_page_key":"wiki:page:a","layer":"alice","version":"v1:a",
                "status":"renamed","holders":[],"future":1}"#,
        )
        .unwrap();
        assert_eq!(reply.sections_moved, 0);
        let reply: PageRestoreResponse = serde_json::from_str(
            r#"{"page_key":"wiki:page:a","layer":"alice","version":"v1:a","status":"written","holders":[],"future":1}"#,
        )
        .unwrap();
        assert_eq!(reply.sections_created, 0);
    }

    #[test]
    fn publish_requests_refuse_unknown_fields_and_the_reply_accepts_them() {
        let publish: PagePublishRequest = serde_json::from_str(
            r#"{"slug":"a","to_layer":"shared","expected_version":"absent","expected_source_version":"v1:a"}"#,
        )
        .unwrap();
        assert_eq!(publish.to_layer, LayerId::new("shared").unwrap());
        assert_eq!(publish.from_layer, None);
        let publish: PagePublishRequest = serde_json::from_str(
            r#"{"slug":"a","to_layer":"shared","from_layer":"alice","expected_version":"absent",
                "expected_source_version":"v1:a"}"#,
        )
        .unwrap();
        assert_eq!(publish.from_layer, Some(LayerId::new("alice").unwrap()));
        for body in [
            r#"{"slug":"a","to_layer":"shared","expected_version":"absent","expected_source_version":"v1:a","actor":"me"}"#,
            r#"{"slug":"a","to_layer":"shared","expected_version":"absent"}"#,
            r#"{"slug":"a","to_layer":"shared","expected_source_version":"v1:a"}"#,
            r#"{"slug":"a","expected_version":"absent","expected_source_version":"v1:a"}"#,
        ] {
            assert!(serde_json::from_str::<PagePublishRequest>(body).is_err(), "{body}");
        }
        let reply: PagePublishResponse = serde_json::from_str(
            r#"{"page_key":"wiki:page:a","layer":"shared","version":"v1:a","status":"written","holders":[],"future":1}"#,
        )
        .unwrap();
        assert_eq!(reply.sections_created, 0);
    }

    #[test]
    fn a_stats_reply_from_an_older_server_still_reads() {
        let stats: MemoryStatsResponse =
            serde_json::from_str(r#"{"total_memories":3,"per_layer":[{"layer_id":"alice","count":3}]}"#).unwrap();
        assert_eq!(stats.timeline_bytes, None);
        assert_eq!(stats.per_layer[0].retired, 0);
        assert!(stats.per_layer[0].namespaces.is_empty());
    }

    #[test]
    fn a_page_view_round_trips() {
        let view = PageGetResponse {
            page_key: "ingest:doc:wiki:1".to_owned(),
            title: Some("T".to_owned()),
            source_url: None,
            chosen_layer: LayerId::new("shared").unwrap(),
            chosen_by: "priority".to_owned(),
            holders: vec![PageHolderDto {
                layer: LayerId::new("shared").unwrap(),
                live_sections: 2,
                version: Some("v1:abc".to_owned()),
                writable: true,
            }],
            version: Some("v1:abc".to_owned()),
            page_frontmatter: Some("title: T".to_owned()),
            sections: vec![PageSectionDto {
                anchor: "a".to_owned(),
                heading_path: vec!["A".to_owned(), "B".to_owned()],
                text: "body".to_owned(),
                order_unknown: true,
                probably_stale: true,
                unstripped: vec!["prefix_shape".to_owned()],
                non_contiguous: true,
                heading_path_ambiguous: true,
                citations: vec![
                    PageCitationDto {
                        kind: "cite".to_owned(),
                        syntax: Some("md".to_owned()),
                        target: Some("wiki:page:other".to_owned()),
                        fragment: Some("intro".to_owned()),
                        raw: "[x](elastane:wiki:page:other:intro)".to_owned(),
                        redacted: false,
                        status: "retired".to_owned(),
                        match_kind: Some("exact".to_owned()),
                        page: Some("wiki:page:other".to_owned()),
                        section: Some("intro".to_owned()),
                        candidates: Vec::new(),
                        layer: Some(LayerId::new("shared").unwrap()),
                        probably_stale: false,
                        successor: Some("wiki:page:other:intro-2".to_owned()),
                        note: None,
                    },
                    PageCitationDto {
                        kind: "link".to_owned(),
                        syntax: Some("wiki".to_owned()),
                        target: Some("Setup".to_owned()),
                        fragment: None,
                        raw: "[[Setup]]".to_owned(),
                        redacted: false,
                        status: "ambiguous".to_owned(),
                        match_kind: Some("filename".to_owned()),
                        page: None,
                        section: None,
                        candidates: vec![PageCandidateDto {
                            page_key: "ingest:doc:docs:setup.md".to_owned(),
                            layers: vec![LayerId::new("shared").unwrap(), LayerId::new("team").unwrap()],
                        }],
                        layer: None,
                        probably_stale: false,
                        successor: None,
                        note: Some("2 pages answer the link".to_owned()),
                    },
                ],
                chunks: vec![PageChunkDto {
                    canonical_id: "ingest:doc:wiki:1:a".to_owned(),
                    index_known: false,
                }],
            }],
            section_count: 2,
            probably_stale_count: 1,
            sections_without_cites: 1,
            hidden_decrees: vec![PageHiddenDecreeDto {
                layer: LayerId::new("other").unwrap(),
                strength: "binding".to_owned(),
                canonical_id: "ingest:doc:wiki:1:b".to_owned(),
            }],
            unparseable_ids: 3,
        };
        let json = serde_json::to_string(&view).unwrap();
        assert_eq!(serde_json::from_str::<PageGetResponse>(&json).unwrap(), view);
        // The match kind goes over the wire as `match`.
        assert!(json.contains(r#""match":"filename""#), "{json}");
    }

    #[test]
    fn a_citation_from_an_older_server_reads_as_a_cite_and_a_list_request_accepts_a_namespace() {
        let citation: PageCitationDto =
            serde_json::from_str(r#"{"target":"wiki:page:a","fragment":"x","raw":"r","status":"resolved"}"#).unwrap();
        assert_eq!(citation.kind, "cite");
        assert!(citation.candidates.is_empty() && !citation.redacted && citation.match_kind.is_none());
        let request: PageListRequest = serde_json::from_str(r#"{"namespace":"wiki:page:"}"#).unwrap();
        assert_eq!(request.namespace.as_deref(), Some("wiki:page:"));
        assert!(serde_json::from_str::<PageListRequest>(r#"{"bogus":1}"#).is_err());
        // A row from an older server has no summary.
        let row: PageSummaryDto = serde_json::from_str(
            r#"{"page_key":"k","chosen_layer":"a","chosen_by":"priority","holders":[],"section_count":1}"#,
        )
        .unwrap();
        assert_eq!((row.summary, row.sections_without_cites), (None, 0));
    }

    #[test]
    fn a_backlinks_request_is_strict_and_its_response_ignores_unknown_fields() {
        let request: PageBacklinksRequest =
            serde_json::from_str(r#"{"target":"t","layer_id":"shared","after":"k","limit":5}"#).unwrap();
        assert_eq!((request.after.as_deref(), request.limit), (Some("k"), Some(5)));
        assert!(serde_json::from_str::<PageBacklinksRequest>(r#"{"target":"t","future":1}"#).is_err());
        assert!(serde_json::from_str::<PageBacklinksRequest>(r#"{}"#).is_err());
        let reply: PageBacklinksResponse = serde_json::from_str(
            r#"{"page_key":"k","rows":[{"page_key":"c","layer":"shared","entries":[
                {"section":"s","kind":"link","match":"filename","status":"resolved","future":1}]}],"future":1}"#,
        )
        .unwrap();
        assert_eq!(reply.rows[0].entries[0].match_kind.as_deref(), Some("filename"));
        assert_eq!((reply.sections_without_cites, reply.target_live), (0, false));
        let json = serde_json::to_string(&reply).unwrap();
        assert!(json.contains(r#""match":"filename""#), "{json}");
        assert_eq!(serde_json::from_str::<PageBacklinksResponse>(&json).unwrap(), reply);
    }

    #[test]
    fn add_and_batch_requests_carry_the_id_field_and_the_revision() {
        let add: MemoryAddRequest =
            serde_json::from_str(r#"{"content":"x","actor":"me","canonical_id":"notes:a","write_revision":1}"#)
                .unwrap();
        assert_eq!(add.canonical_id.as_deref(), Some("notes:a"));
        assert_eq!(add.write_revision, Some(1));
        let batch: MemoryAddBatchRequest = serde_json::from_str(r#"{"items":[],"write_revision":1}"#).unwrap();
        assert_eq!(batch.write_revision, Some(1));
        // Ingestion leaves both unset, and they stay off the wire.
        let plain: MemoryAddBatchRequest = serde_json::from_str(r#"{"items":[]}"#).unwrap();
        assert!(!serde_json::to_string(&plain).unwrap().contains("write_revision"));
        // Unknown fields still fail loudly.
        assert!(serde_json::from_str::<MemoryAddRequest>(r#"{"content":"x","actor":"me","bogus":1}"#).is_err());
    }

    /// Catches a new client that reads an old server's reply as a failure or as a count of zero. The old shapes carry no
    /// count, so the field must read as absent.
    #[test]
    fn an_import_reply_without_the_discard_count_reads_as_not_reported() {
        let memory: MemoryImportResponse =
            serde_json::from_str(r#"{"canonical_id":"notes:a","layer_id":"shared"}"#).unwrap();
        assert_eq!(memory.discarded_commit_sources, None);

        let sync: SyncImportResponse = serde_json::from_str(r#"{"ok":true}"#).unwrap();
        assert!(sync.ok);
        assert_eq!(sync.discarded_commit_sources, None);

        let zero: SyncImportResponse = serde_json::from_str(r#"{"ok":true,"discarded_commit_sources":0}"#).unwrap();
        assert_eq!(zero.discarded_commit_sources, Some(0));
    }

    /// Catches a new client that reads an old server's internalize reply as a failure or as a count of zero, and a
    /// new server whose reply an old client refuses. It cannot prove the server fills the count.
    #[test]
    fn an_internalize_reply_carries_the_discard_count_only_when_reported() {
        #[derive(Deserialize)]
        struct OldInternalize {
            canonical_id: String,
            edges_imported: usize,
            dropped_edges: Vec<(String, String)>,
        }

        let old: InternalizeResponse =
            serde_json::from_str(r#"{"canonical_id":"notes:a","edges_imported":2,"dropped_edges":[]}"#).unwrap();
        assert_eq!(old.discarded_commit_sources, None);

        let reported = serde_json::to_string(&InternalizeResponse {
            canonical_id: "notes:a".to_owned(),
            edges_imported: 2,
            dropped_edges: Vec::new(),
            discarded_commit_sources: Some(1),
        })
        .unwrap();
        assert!(reported.contains(r#""discarded_commit_sources":1"#));
        let seen_by_old: OldInternalize = serde_json::from_str(&reported).unwrap();
        assert_eq!(seen_by_old.canonical_id, "notes:a");
        assert_eq!(seen_by_old.edges_imported, 2);
        assert!(seen_by_old.dropped_edges.is_empty());

        let unreported = serde_json::to_string(&InternalizeResponse {
            canonical_id: "notes:a".to_owned(),
            edges_imported: 2,
            dropped_edges: Vec::new(),
            discarded_commit_sources: None,
        })
        .unwrap();
        assert!(!unreported.contains("discarded_commit_sources"));
    }

    /// Catches a new server whose reply an old client refuses. The old client's reply types are `ok` alone and the
    /// two original import fields alone, and neither denies unknown fields.
    #[test]
    fn an_import_reply_with_the_discard_count_still_reads_in_the_old_shape() {
        #[derive(Deserialize)]
        struct OldAck {
            ok: bool,
        }
        #[derive(Deserialize)]
        struct OldMemoryImport {
            canonical_id: String,
            layer_id: LayerId,
        }

        let sync = serde_json::to_string(&SyncImportResponse {
            ok: true,
            discarded_commit_sources: Some(2),
        })
        .unwrap();
        assert!(serde_json::from_str::<OldAck>(&sync).unwrap().ok);

        let memory = serde_json::to_string(&MemoryImportResponse {
            canonical_id: "notes:a".to_owned(),
            layer_id: LayerId::new("shared").unwrap(),
            discarded_commit_sources: Some(1),
        })
        .unwrap();
        let old: OldMemoryImport = serde_json::from_str(&memory).unwrap();
        assert_eq!(old.canonical_id, "notes:a");
        assert_eq!(old.layer_id.as_str(), "shared");
    }
}

#[cfg(test)]
mod sync_extension_tests {
    use super::*;
    use elastane_core::{DatabaseSyncCursor, SyncKey, SyncProvenanceFilter};

    fn key() -> SyncKey {
        SyncKey {
            source_db_id: "source".into(),
            source_layer: LayerId::new("a").unwrap(),
            target_db_id: "target".into(),
            target_layer: LayerId::new("b").unwrap(),
            rule_id: None,
        }
    }

    #[test]
    fn sync_extensions_trip_old_request_parsers_and_omit_unrequested_responses() {
        let filter = SyncProvenanceFilter {
            source_db_id: "source".into(),
            source_instance: "local://source".into(),
            source_layer: LayerId::new("a").unwrap(),
        };
        for request in [
            SyncListRequest {
                layer_id: LayerId::new("a").unwrap(),
                provenance: Some(filter.clone()),
                retired_candidates: None,
                database_id: false,
            },
            SyncListRequest {
                layer_id: LayerId::new("a").unwrap(),
                provenance: None,
                retired_candidates: Some(vec!["gone".into()]),
                database_id: false,
            },
            SyncListRequest {
                layer_id: LayerId::new("a").unwrap(),
                provenance: None,
                retired_candidates: None,
                database_id: true,
            },
        ] {
            assert!(serde_json::from_value::<LayerRequest>(serde_json::to_value(request).unwrap()).is_err());
        }
        let cursor = DatabaseSyncCursor {
            key: key(),
            checkpoint: None,
            updated_at_ms: 0,
        };
        let upsert = serde_json::to_value(DatabaseCursorUpsertRequest {
            cursor,
            reset_watermark: false,
        })
        .unwrap();
        assert!(serde_json::from_value::<SyncCursor>(upsert).is_err());
        let lookup = serde_json::to_value(DatabaseCursorLookupRequest { key: key() }).unwrap();
        assert!(serde_json::from_value::<SyncCursorLookupRequest>(lookup).is_err());
        let timeline = serde_json::to_value(SyncTimelineRequest {
            layer_id: LayerId::new("a").unwrap(),
            after_entry_id: 0,
            exact_entry_id: Some(1),
        })
        .unwrap();
        assert!(serde_json::from_value::<LayerTimelineAfterRequest>(timeline).is_err());
        let stamp = serde_json::to_value(SyncInsertEdgeRequest {
            layer_id: LayerId::new("b").unwrap(),
            canonical_id: "n".into(),
            sync_stamp: filter,
            completion: None,
        })
        .unwrap();
        assert!(serde_json::from_value::<InsertEdgeRequest>(stamp).is_err());
        let completion = serde_json::to_value(SyncInsertEdgeRequest {
            layer_id: LayerId::new("b").unwrap(),
            canonical_id: "n".into(),
            sync_stamp: elastane_core::SyncProvenanceFilter {
                source_db_id: "db".into(),
                source_instance: "source".into(),
                source_layer: LayerId::new("a").unwrap(),
            },
            completion: Some(elastane_core::SyncEdgeCompletion {
                inserted_at: Some(1),
                edges: Vec::new(),
            }),
        })
        .unwrap();
        assert!(serde_json::from_value::<InsertEdgeRequest>(completion).is_err());
        let import = serde_json::to_value(SyncImportRequest {
            layer_id: LayerId::new("b").unwrap(),
            subgraph: Subgraph {
                canonical_id: "n".into(),
                label: "Concept".into(),
                properties: HashMap::new(),
                edges: Vec::new(),
            },
            metadata: ImportMetadata::empty(),
            copy_incoming_edges: true,
        })
        .unwrap();
        assert!(serde_json::from_value::<LayerImportRequest>(import).is_err());
        let removal = serde_json::to_value(SyncRemoveRequest {
            layer_id: LayerId::new("b").unwrap(),
            canonical_id: "n".into(),
            record_delete: true,
        })
        .unwrap();
        assert!(serde_json::from_value::<LayerNodeRequest>(removal).is_err());
        let response = serde_json::to_value(SyncListResponse {
            canonical_ids: vec![],
            retired_at: None,
            database_id: None,
        })
        .unwrap();
        assert_eq!(response, serde_json::json!({"canonical_ids": []}));
        let malformed = serde_json::json!({"key": key(), "typo": true});
        assert!(serde_json::from_value::<DatabaseCursorLookupRequest>(malformed).is_err());
        assert!(
            serde_json::from_value::<DatabaseCursorUpsertRequest>(
                serde_json::json!({"cursor": {}, "reset_watermark": false})
            )
            .is_err()
        );
    }
}
