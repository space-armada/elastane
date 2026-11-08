use std::collections::HashMap;
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use serde::Serialize;

use elastane_protocol::{
    AggregateDirectionDto, AggregateEntryDto, AnchorKindDto, GraphAggregateRequest, GraphAggregateResponse,
    GraphNeighborsRequest, GraphNeighborsResponse, GraphNodeDto, GraphOrphansRequest, GraphOrphansResponse,
    GraphPathDto, GraphPathRequest, GraphPathResponse, NeighborNodeDto, PathEdgeDto,
};

use crate::transport::{Transport, connect_transport_with_instance, destroy_session, open_existing, post_json};
use crate::{CliError, CliResult, instance};

/// Actor recorded on timeline entries for operator duplicate-review verdicts.
const DUPLICATES_ACTOR: &str = "graph-duplicates";

/// Actor recorded on timeline entries for operator relation-review verdicts.
const RELATIONS_ACTOR: &str = "graph-relations";

// ---------------------------------------------------------------------------
// Output format
// ---------------------------------------------------------------------------

/// Graph queries render tree-shaped results, so they use a `tree | json` set
/// rather than the flat `table`/`jsonl` formats the memory commands use.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub(crate) enum GraphOutput {
    #[default]
    Tree,
    Json,
}

/// Which node kind's `POSSIBLE_DUPLICATE` candidate pairs to list. `Entity`
/// (the default) renders pairs by their `name`; `Memory` renders the
/// fact-flavored read of the same edge type, by `body` preview.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub(crate) enum DuplicateKind {
    #[default]
    Entity,
    Memory,
}

/// Which edge direction(s) count toward a node's `graph aggregate` rank. `In`
/// (the default) ranks by inbound edges — "most depended-upon"; `Out` by
/// outbound; `Both` sums them.
#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub(crate) enum GraphDirection {
    #[default]
    In,
    Out,
    Both,
}

impl GraphDirection {
    fn to_dto(self) -> AggregateDirectionDto {
        match self {
            GraphDirection::In => AggregateDirectionDto::In,
            GraphDirection::Out => AggregateDirectionDto::Out,
            GraphDirection::Both => AggregateDirectionDto::Both,
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum GraphAction {
    /// Walk outward from a node and print the nodes reachable within a depth.
    Neighbors {
        /// Anchor node: a `canonical_id` by default, or an entity name with `--by-name`.
        anchor: String,

        /// Maximum number of hops to walk out from the anchor.
        #[arg(long, default_value_t = 1)]
        depth: usize,

        /// Maximum number of nodes to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Only traverse to entities of this type.
        #[arg(long)]
        entity_type: Option<String>,

        /// Only walk `RELATES_TO` edges carrying this relation type.
        #[arg(long)]
        relation_type: Option<String>,

        /// Treat the anchor as an entity name to resolve rather than a canonical ID.
        #[arg(long)]
        by_name: bool,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,

        #[arg(short, long)]
        project: Option<PathBuf>,

        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Find the shortest path connecting two nodes.
    Path {
        /// Source node: a `canonical_id` by default, or an entity name with `--by-name`.
        source: String,

        /// Target node: a `canonical_id` by default, or an entity name with `--by-name`.
        target: String,

        /// Maximum number of hops to search before giving up.
        #[arg(long, default_value_t = 5)]
        max_depth: usize,

        /// Treat both endpoints as entity names to resolve rather than canonical IDs.
        #[arg(long)]
        by_name: bool,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,

        #[arg(short, long)]
        project: Option<PathBuf>,

        #[arg(short, long)]
        instance: Option<String>,
    },

    /// List nodes missing a given edge type (an absence query).
    Orphans {
        /// Report entities with no edge of this relation type (a `RELATES_TO`
        /// relation such as `owns`) or grafeo edge type (such as `MENTIONS`).
        #[arg(long)]
        missing: String,

        /// Only scan entities of this type.
        #[arg(long)]
        entity_type: Option<String>,

        /// Maximum number of nodes to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,

        #[arg(short, long)]
        project: Option<PathBuf>,

        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Rank nodes by how many edges of a relation type touch them.
    Aggregate {
        /// Relation type to count: a `RELATES_TO` relation (such as `owns`) or a
        /// grafeo edge type (such as `MENTIONS`). Required unless `--all` is given.
        relation: Option<String>,

        /// Count every edge type instead of a single relation. Mutually
        /// exclusive with a `relation` argument; one of the two is required.
        #[arg(long)]
        all: bool,

        /// Which edge direction counts toward a node's rank.
        #[arg(long, value_enum, default_value_t = GraphDirection::In)]
        direction: GraphDirection,

        /// Only rank entities of this type (does not constrain non-entity nodes).
        #[arg(long)]
        entity_type: Option<String>,

        /// Maximum number of nodes to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,

        #[arg(short, long)]
        project: Option<PathBuf>,

        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Review the duplicate candidate pairs the resolution sweep flagged.
    ///
    /// Local-only direct-DB maintenance: it opens the database under the
    /// advisory lock and applies the retired filter itself, so it takes a
    /// database slug and `--layer` rather than `--instance`.
    Duplicates {
        #[command(subcommand)]
        action: DuplicatesAction,
    },

    /// Trace a fact, entity, or relation back to the source chunk(s) it was
    /// derived from.
    ///
    /// Local-only direct-DB maintenance: it reads `DERIVED_FROM` and
    /// `MENTIONS` edges without the default retired filter, so a fact whose
    /// source chunk (or the fact itself) has since been retired is still
    /// traceable. It takes a database slug and `--layer` rather than
    /// `--instance`, matching `Duplicates`.
    Provenance {
        #[command(subcommand)]
        action: ProvenanceAction,
    },

    /// Review the `RELATES_TO` relations graph enrichment extracted.
    ///
    /// Local-only direct-DB maintenance, matching `Duplicates`: reject
    /// hard-deletes the specific `(source, relation_type, target)` edge and
    /// records a suppression marker so re-extraction does not resurrect it.
    /// It takes a database slug and `--layer` rather than `--instance`.
    Relations {
        #[command(subcommand)]
        action: RelationsAction,
    },
}

/// Verdicts over the `POSSIBLE_DUPLICATE` candidate pairs.
#[derive(Debug, Subcommand)]
pub(crate) enum DuplicatesAction {
    /// List the open candidate pairs awaiting a verdict.
    List {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Layer to review.
        #[arg(long)]
        layer: String,

        /// Which node kind's candidate pairs to list.
        #[arg(long, value_enum, default_value_t = DuplicateKind::Entity)]
        kind: DuplicateKind,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,
    },

    /// Confirm a pair is one entity and merge it now.
    Accept {
        /// Database slug name.
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the pair.
        #[arg(long)]
        layer: String,

        /// First candidate `canonical_id`.
        cid_a: String,

        /// Second candidate `canonical_id`.
        cid_b: String,

        /// Force this `canonical_id` (one of the pair) to survive the merge,
        /// overriding the deterministic survivor selection.
        #[arg(long)]
        survivor: Option<String>,
    },

    /// Confirm a pair is distinct, suppressing it from future review.
    Reject {
        /// Database slug name.
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the pair.
        #[arg(long)]
        layer: String,

        /// First candidate `canonical_id`.
        cid_a: String,

        /// Second candidate `canonical_id`.
        cid_b: String,
    },
}

/// Which node or edge a `graph provenance` trace addresses.
#[derive(Debug, Subcommand)]
pub(crate) enum ProvenanceAction {
    /// Trace a fact (`Memory` node) back to its source chunk(s).
    Fact {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the fact.
        #[arg(long)]
        layer: String,

        /// The fact's `canonical_id`.
        canonical_id: String,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,
    },

    /// Trace an entity back to the fact(s) that mention it, and each fact's
    /// source chunk(s).
    Entity {
        /// Database slug name.
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the entity.
        #[arg(long)]
        layer: String,

        /// The entity's `canonical_id`.
        canonical_id: String,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,
    },

    /// Trace a `RELATES_TO` relation back to the candidate fact(s) that
    /// mention both endpoints.
    ///
    /// `RELATES_TO` carries no back-reference to the fact that asserted it,
    /// so the result is a candidate set, not a single authoritative source.
    Relation {
        /// Database slug name.
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the relation.
        #[arg(long)]
        layer: String,

        /// Source entity `canonical_id`.
        source: String,

        /// Relation type carried on the `RELATES_TO` edge.
        #[arg(long = "relation-type")]
        relation_type: String,

        /// Target entity `canonical_id`.
        target: String,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,
    },
}

/// Verdicts over the live `RELATES_TO` relations extracted between entities.
#[derive(Debug, Subcommand)]
pub(crate) enum RelationsAction {
    /// List the live relations awaiting review.
    List {
        /// Database slug name (resolves to ~/.local/share/elastane/dbs/<name>/).
        #[arg(default_value = "default")]
        name: String,

        /// Layer to review.
        #[arg(long)]
        layer: String,

        /// Only list relations carrying this relation type.
        #[arg(long = "relation-type")]
        relation_type: Option<String>,

        /// Maximum number of relations to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        #[arg(short, long, value_enum, default_value_t = GraphOutput::Tree)]
        output: GraphOutput,
    },

    /// Confirm a relation is correct.
    Accept {
        /// Database slug name.
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the relation.
        #[arg(long)]
        layer: String,

        /// Source entity `canonical_id`.
        source: String,

        /// Relation type carried on the `RELATES_TO` edge.
        #[arg(long = "relation-type")]
        relation_type: String,

        /// Target entity `canonical_id`.
        target: String,
    },

    /// Confirm a relation is wrong, suppressing it from future extraction.
    Reject {
        /// Database slug name.
        #[arg(default_value = "default")]
        name: String,

        /// Layer holding the relation.
        #[arg(long)]
        layer: String,

        /// Source entity `canonical_id`.
        source: String,

        /// Relation type carried on the `RELATES_TO` edge.
        #[arg(long = "relation-type")]
        relation_type: String,

        /// Target entity `canonical_id`.
        target: String,
    },
}

pub(crate) fn run_graph(action: GraphAction) -> CliResult<()> {
    // The duplicate-review verdicts and provenance traces are local-only
    // direct-DB maintenance: they open the database directly rather than
    // riding the data-plane transport the read queries use, so they are
    // routed away before any server connect.
    if let GraphAction::Duplicates { action } = action {
        return run_duplicates(action);
    }
    if let GraphAction::Provenance { action } = action {
        return run_provenance(action);
    }
    if let GraphAction::Relations { action } = action {
        return run_relations(action);
    }
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_graph_async(action))
}

async fn run_graph_async(action: GraphAction) -> CliResult<()> {
    let (project, instance) = extract_common(&action);
    let (transport, session_id) = connect_transport_with_instance(project, instance).await?;

    let result = match action {
        GraphAction::Neighbors {
            anchor,
            depth,
            limit,
            entity_type,
            relation_type,
            by_name,
            output,
            ..
        } => {
            cmd_neighbors(
                &transport,
                session_id.as_deref(),
                &anchor,
                depth,
                limit,
                entity_type,
                relation_type,
                by_name,
                output,
            )
            .await
        }
        GraphAction::Path {
            source,
            target,
            max_depth,
            by_name,
            output,
            ..
        } => {
            cmd_path(
                &transport,
                session_id.as_deref(),
                &source,
                &target,
                max_depth,
                by_name,
                output,
            )
            .await
        }
        GraphAction::Orphans {
            missing,
            entity_type,
            limit,
            output,
            ..
        } => cmd_orphans(&transport, session_id.as_deref(), &missing, entity_type, limit, output).await,
        GraphAction::Aggregate {
            relation,
            all,
            direction,
            entity_type,
            limit,
            output,
            ..
        } => {
            cmd_aggregate(
                &transport,
                session_id.as_deref(),
                relation,
                all,
                direction,
                entity_type,
                limit,
                output,
            )
            .await
        }
        GraphAction::Duplicates { .. } => unreachable!("Duplicates is routed locally in run_graph"),
        GraphAction::Provenance { .. } => unreachable!("Provenance is routed locally in run_graph"),
        GraphAction::Relations { .. } => unreachable!("Relations is routed locally in run_graph"),
    };

    if let Some(sid) = &session_id {
        destroy_session(&transport, sid).await;
    }

    result
}

/// Extract the common `--project` and `--instance` fields from any variant.
fn extract_common(action: &GraphAction) -> (Option<&Path>, Option<&str>) {
    match action {
        GraphAction::Neighbors { project, instance, .. }
        | GraphAction::Path { project, instance, .. }
        | GraphAction::Orphans { project, instance, .. }
        | GraphAction::Aggregate { project, instance, .. } => (project.as_deref(), instance.as_deref()),
        GraphAction::Duplicates { .. } => unreachable!("Duplicates is routed locally in run_graph"),
        GraphAction::Provenance { .. } => unreachable!("Provenance is routed locally in run_graph"),
        GraphAction::Relations { .. } => unreachable!("Relations is routed locally in run_graph"),
    }
}

// ---------------------------------------------------------------------------
// Duplicate review (local-only direct-DB)
// ---------------------------------------------------------------------------

fn run_duplicates(action: DuplicatesAction) -> CliResult<()> {
    match action {
        DuplicatesAction::List {
            name,
            layer,
            kind,
            output,
        } => cmd_duplicates_list(&name, &layer, kind, output),
        DuplicatesAction::Accept {
            name,
            layer,
            cid_a,
            cid_b,
            survivor,
        } => cmd_duplicates_accept(&name, &layer, &cid_a, &cid_b, survivor.as_deref()),
        DuplicatesAction::Reject {
            name,
            layer,
            cid_a,
            cid_b,
        } => cmd_duplicates_reject(&name, &layer, &cid_a, &cid_b),
    }
}

fn require_layer<'a>(manager: &elastane_engine::DatabaseManager, name: &str, layer: &'a str) -> CliResult<&'a str> {
    if manager.layer_ids().contains(&layer) {
        Ok(layer)
    } else {
        Err(CliError::Validation {
            reason: format!("layer `{layer}` not found in database `{name}`"),
        })
    }
}

fn cmd_duplicates_list(name: &str, layer: &str, kind: DuplicateKind, output: GraphOutput) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let stack = manager.build_layer_stack()?;

    match kind {
        DuplicateKind::Entity => {
            let pairs = elastane_engine::list_possible_duplicates(&stack, layer)?;
            match output {
                GraphOutput::Json => print_json(&pairs),
                GraphOutput::Tree => render_duplicates_tree(layer, &pairs),
            }
        }
        DuplicateKind::Memory => {
            let pairs = elastane_engine::list_fact_duplicates(&stack, layer)?;
            match output {
                GraphOutput::Json => print_json(&pairs),
                GraphOutput::Tree => render_fact_duplicates_tree(layer, &pairs),
            }
        }
    }
    Ok(())
}

fn cmd_duplicates_accept(name: &str, layer: &str, cid_a: &str, cid_b: &str, survivor: Option<&str>) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let mut stack = manager.build_layer_stack()?;

    let transaction = stack.begin_write(layer)?;
    let outcome = elastane_engine::accept_duplicate(&transaction, layer, cid_a, cid_b, survivor, DUPLICATES_ACTOR)?;
    transaction.finish()?;
    println!(
        "merged {loser} into {survivor} (mentions re-anchored: {m}, relations re-anchored: {r}, self-loops dropped: {s})",
        loser = outcome.loser_canonical_id,
        survivor = outcome.survivor_canonical_id,
        m = outcome.mentions_reanchored,
        r = outcome.relations_reanchored,
        s = outcome.self_loops_dropped,
    );
    Ok(())
}

fn cmd_duplicates_reject(name: &str, layer: &str, cid_a: &str, cid_b: &str) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let mut stack = manager.build_layer_stack()?;

    let transaction = stack.begin_write(layer)?;
    elastane_engine::reject_duplicate(&transaction, layer, cid_a, cid_b, DUPLICATES_ACTOR)?;
    transaction.finish()?;
    println!("recorded {cid_a} and {cid_b} as distinct; they will not re-surface for review");
    Ok(())
}

/// Renders the candidate pairs as a flat indented list. An empty set is an
/// explicit `(none)`, never silent.
fn render_duplicates_tree(layer: &str, pairs: &[elastane_engine::PossibleDuplicatePair]) {
    println!("possible duplicates in `{layer}`:");
    if pairs.is_empty() {
        println!("  (none)");
        return;
    }
    for pair in pairs {
        println!(
            "  {high} ({high_name}) <-> {low} ({low_name})  score={score:.3} method={method}",
            high = pair.high_canonical_id,
            high_name = pair.high_name,
            low = pair.low_canonical_id,
            low_name = pair.low_name,
            score = pair.score,
            method = pair.method,
        );
    }
}

/// Renders the candidate fact pairs as a flat indented list, each body preview
/// truncated so a long chunk does not dominate the line. An empty set is an
/// explicit `(none)`, never silent.
fn render_fact_duplicates_tree(layer: &str, pairs: &[elastane_engine::FactDuplicatePair]) {
    println!("possible duplicate memories in `{layer}`:");
    if pairs.is_empty() {
        println!("  (none)");
        return;
    }
    for pair in pairs {
        println!(
            "  {high} ({high_body}) <-> {low} ({low_body})  score={score:.3} method={method}",
            high = pair.high_canonical_id,
            high_body = truncate(&pair.high_body, 60),
            low = pair.low_canonical_id,
            low_body = truncate(&pair.low_body, 60),
            score = pair.score,
            method = pair.method,
        );
    }
}

// ---------------------------------------------------------------------------
// Provenance trace (local-only direct-DB)
// ---------------------------------------------------------------------------

fn run_provenance(action: ProvenanceAction) -> CliResult<()> {
    match action {
        ProvenanceAction::Fact {
            name,
            layer,
            canonical_id,
            output,
        } => cmd_provenance_fact(&name, &layer, &canonical_id, output),
        ProvenanceAction::Entity {
            name,
            layer,
            canonical_id,
            output,
        } => cmd_provenance_entity(&name, &layer, &canonical_id, output),
        ProvenanceAction::Relation {
            name,
            layer,
            source,
            relation_type,
            target,
            output,
        } => cmd_provenance_relation(&name, &layer, &source, &relation_type, &target, output),
    }
}

fn cmd_provenance_fact(name: &str, layer: &str, canonical_id: &str, output: GraphOutput) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let stack = manager.build_layer_stack()?;

    let trace = elastane_engine::trace_fact(&stack, layer, canonical_id)?.ok_or_else(|| CliError::Validation {
        reason: format!("canonical_id `{canonical_id}` not found in layer `{layer}`"),
    })?;

    match output {
        GraphOutput::Json => print_json(&trace),
        GraphOutput::Tree => render_fact_provenance_tree(&trace, 0),
    }
    Ok(())
}

fn cmd_provenance_entity(name: &str, layer: &str, canonical_id: &str, output: GraphOutput) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let stack = manager.build_layer_stack()?;

    let trace = elastane_engine::trace_entity(&stack, layer, canonical_id)?.ok_or_else(|| CliError::Validation {
        reason: format!("canonical_id `{canonical_id}` not found in layer `{layer}`"),
    })?;

    match output {
        GraphOutput::Json => print_json(&trace),
        GraphOutput::Tree => render_entity_provenance_tree(&trace),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_provenance_relation(
    name: &str,
    layer: &str,
    source: &str,
    relation_type: &str,
    target: &str,
    output: GraphOutput,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let stack = manager.build_layer_stack()?;

    let trace = elastane_engine::trace_relation(&stack, layer, source, relation_type, target)?.ok_or_else(|| {
        CliError::Validation {
            reason: format!("`{source}` or `{target}` not found in layer `{layer}`"),
        }
    })?;

    match output {
        GraphOutput::Json => print_json(&trace),
        GraphOutput::Tree => render_relation_provenance_tree(&trace),
    }
    Ok(())
}

/// Renders a fact's provenance at `depth` indent levels: the fact itself
/// (with its retired state, if any) and its source chunk coordinates.
fn render_fact_provenance_tree(fact: &elastane_engine::FactProvenance, depth: usize) {
    let indent = "  ".repeat(depth);
    println!(
        "{indent}fact {}{}",
        fact.fact_canonical_id,
        retired_suffix(fact.retired_at)
    );
    if let Some(body) = &fact.body {
        println!("{indent}  body: {}", truncate(body, 80));
    }
    if fact.chunks.is_empty() {
        println!("{indent}  derived from: (none)");
        return;
    }
    println!("{indent}  derived from {} chunk(s):", fact.chunks.len());
    for chunk in &fact.chunks {
        render_chunk_coordinate(chunk, depth + 2);
    }
}

/// Renders a chunk's page and section coordinates at `depth` indent levels.
fn render_chunk_coordinate(chunk: &elastane_engine::ChunkCoordinate, depth: usize) {
    let indent = "  ".repeat(depth);
    println!("{indent}{}{}", chunk.canonical_id, retired_suffix(chunk.retired_at));

    let page = chunk
        .title
        .clone()
        .or_else(|| chunk.source_file.clone())
        .unwrap_or_else(|| "(unknown)".to_string());
    let page_ref = chunk
        .source_url
        .clone()
        .or_else(|| chunk.source_page_id.clone())
        .unwrap_or_else(|| {
            format!(
                "{}/{}",
                chunk.source_directory.as_deref().unwrap_or("?"),
                chunk.source_file.as_deref().unwrap_or("?"),
            )
        });
    println!("{indent}  page: {page} ({page_ref})");

    let section = chunk
        .heading_path
        .clone()
        .or_else(|| chunk.section_anchor.clone())
        .unwrap_or_else(|| "(root)".to_string());
    println!("{indent}  section: {section}");
}

/// Renders an entity's provenance: the entity itself and every mentioning
/// fact's own provenance trace, nested.
fn render_entity_provenance_tree(entity: &elastane_engine::EntityProvenance) {
    println!(
        "entity {} ({}){}",
        entity.entity_canonical_id,
        entity.name.as_deref().unwrap_or("?"),
        retired_suffix(entity.retired_at)
    );
    if entity.facts.is_empty() {
        println!("  mentioned by: (none)");
        return;
    }
    println!("  mentioned by {} fact(s):", entity.facts.len());
    for fact in &entity.facts {
        render_fact_provenance_tree(fact, 2);
    }
}

/// Renders a relation's provenance: whether the `RELATES_TO` edge currently
/// exists, and the candidate fact(s) that mention both endpoints. Candidates
/// are the best available signal, not a claim of exact attribution.
fn render_relation_provenance_tree(relation: &elastane_engine::RelationProvenance) {
    println!(
        "relation {} -[{}]-> {}",
        relation.source_canonical_id, relation.relation_type, relation.target_canonical_id
    );
    println!("  edge found: {}", if relation.edge_found { "yes" } else { "no" });
    if relation.candidate_facts.is_empty() {
        println!("  candidate fact(s) mentioning both endpoints: (none)");
        return;
    }
    println!(
        "  candidate fact(s) mentioning both endpoints ({}):",
        relation.candidate_facts.len()
    );
    for fact in &relation.candidate_facts {
        render_fact_provenance_tree(fact, 2);
    }
}

/// `"  [retired at <ms>]"` when set, empty otherwise.
fn retired_suffix(retired_at: Option<i64>) -> String {
    match retired_at {
        Some(ms) => format!("  [retired at {ms}]"),
        None => String::new(),
    }
}

/// Truncates a body preview to `max` bytes, collapsing embedded newlines so a
/// multi-line chunk still renders on one line.
fn truncate(s: &str, max: usize) -> String {
    let s = s.replace('\n', " ");
    if s.len() <= max {
        s
    } else {
        format!("{}...", &s[..max - 3])
    }
}

// ---------------------------------------------------------------------------
// Relation review (local-only direct-DB)
// ---------------------------------------------------------------------------

fn run_relations(action: RelationsAction) -> CliResult<()> {
    match action {
        RelationsAction::List {
            name,
            layer,
            relation_type,
            limit,
            output,
        } => cmd_relations_list(&name, &layer, relation_type.as_deref(), limit, output),
        RelationsAction::Accept {
            name,
            layer,
            source,
            relation_type,
            target,
        } => cmd_relations_accept(&name, &layer, &source, &relation_type, &target),
        RelationsAction::Reject {
            name,
            layer,
            source,
            relation_type,
            target,
        } => cmd_relations_reject(&name, &layer, &source, &relation_type, &target),
    }
}

fn cmd_relations_list(
    name: &str,
    layer: &str,
    relation_type: Option<&str>,
    limit: usize,
    output: GraphOutput,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let stack = manager.build_layer_stack()?;

    let relations = elastane_engine::list_relations(&stack, layer, relation_type, limit)?;
    match output {
        GraphOutput::Json => print_json(&relations),
        GraphOutput::Tree => render_relations_tree(layer, &relations),
    }
    Ok(())
}

fn cmd_relations_accept(name: &str, layer: &str, source: &str, relation_type: &str, target: &str) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let stack = manager.build_layer_stack()?;

    elastane_engine::accept_relation(&stack, layer, source, relation_type, target)?;
    println!("confirmed {source} -[{relation_type}]-> {target}");
    Ok(())
}

fn cmd_relations_reject(name: &str, layer: &str, source: &str, relation_type: &str, target: &str) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = open_existing(&db_dir)?;
    require_layer(&manager, name, layer)?;
    let mut stack = manager.build_layer_stack()?;

    let transaction = stack.begin_write(layer)?;
    elastane_engine::reject_relation(&transaction, layer, source, relation_type, target, RELATIONS_ACTOR)?;
    transaction.finish()?;
    println!("recorded {source} -[{relation_type}]-> {target} as rejected; it will not re-surface after extraction");
    Ok(())
}

/// Renders the live relations as a flat indented list. An empty set is an
/// explicit `(none)`, never silent.
fn render_relations_tree(layer: &str, relations: &[elastane_engine::RelatesToEdge]) {
    println!("relations in `{layer}`:");
    if relations.is_empty() {
        println!("  (none)");
        return;
    }
    for relation in relations {
        println!(
            "  {source} ({source_name}) -[{relation_type}]-> {target} ({target_name})",
            source = relation.source_canonical_id,
            source_name = relation.source_name.as_deref().unwrap_or("?"),
            relation_type = relation.relation_type,
            target = relation.target_canonical_id,
            target_name = relation.target_name.as_deref().unwrap_or("?"),
        );
    }
}

fn anchor_kind(by_name: bool) -> AnchorKindDto {
    if by_name {
        AnchorKindDto::EntityName
    } else {
        AnchorKindDto::CanonicalId
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn cmd_neighbors(
    transport: &Transport,
    session_id: Option<&str>,
    anchor: &str,
    depth: usize,
    limit: usize,
    entity_type: Option<String>,
    relation_type: Option<String>,
    by_name: bool,
    output: GraphOutput,
) -> CliResult<()> {
    let request = GraphNeighborsRequest {
        anchor: anchor.to_string(),
        anchor_kind: anchor_kind(by_name),
        depth,
        entity_type,
        relation_type,
        limit,
    };
    let bytes = post_json(transport, "/graph/neighbors", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: GraphNeighborsResponse = parse_response(&bytes)?;

    match output {
        GraphOutput::Json => print_json(&response),
        GraphOutput::Tree => render_neighbors_tree(anchor, &response.neighbors),
    }
    Ok(())
}

async fn cmd_path(
    transport: &Transport,
    session_id: Option<&str>,
    source: &str,
    target: &str,
    max_depth: usize,
    by_name: bool,
    output: GraphOutput,
) -> CliResult<()> {
    let request = GraphPathRequest {
        source: source.to_string(),
        target: target.to_string(),
        anchor_kind: anchor_kind(by_name),
        max_depth,
    };
    let bytes = post_json(transport, "/graph/path", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: GraphPathResponse = parse_response(&bytes)?;

    match output {
        GraphOutput::Json => print_json(&response),
        GraphOutput::Tree => match &response.path {
            Some(path) => render_path_tree(path),
            None => println!("no path from {source} to {target} within {max_depth} hop(s)"),
        },
    }
    Ok(())
}

async fn cmd_orphans(
    transport: &Transport,
    session_id: Option<&str>,
    missing: &str,
    entity_type: Option<String>,
    limit: usize,
    output: GraphOutput,
) -> CliResult<()> {
    let request = GraphOrphansRequest {
        entity_type,
        missing: missing.to_string(),
        limit,
    };
    let bytes = post_json(transport, "/graph/orphans", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: GraphOrphansResponse = parse_response(&bytes)?;

    match output {
        GraphOutput::Json => print_json(&response),
        GraphOutput::Tree => render_orphans_tree(missing, &response.orphans),
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_aggregate(
    transport: &Transport,
    session_id: Option<&str>,
    relation: Option<String>,
    all: bool,
    direction: GraphDirection,
    entity_type: Option<String>,
    limit: usize,
    output: GraphOutput,
) -> CliResult<()> {
    // The relation is required as an explicit choice: name a relation or pass
    // `--all`. Neither (or both) is a loud error rather than a silent default.
    let relation = match (relation, all) {
        (Some(_), true) => {
            return Err(CliError::Server {
                reason: "pass a relation or --all, not both".to_string(),
            });
        }
        (None, false) => {
            return Err(CliError::Server {
                reason: "specify a relation type to count, or --all to count every edge type".to_string(),
            });
        }
        (relation, _) => relation,
    };

    let request = GraphAggregateRequest {
        relation: relation.clone(),
        direction: direction.to_dto(),
        entity_type,
        limit,
    };
    let bytes = post_json(transport, "/graph/aggregate", &request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    let response: GraphAggregateResponse = parse_response(&bytes)?;

    match output {
        GraphOutput::Json => print_json(&response),
        GraphOutput::Tree => render_aggregate_tree(relation.as_deref(), direction, &response.entries),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tree rendering
// ---------------------------------------------------------------------------

/// Display label for the edge a node was reached through: the relation type for
/// a `RELATES_TO` edge, the edge type otherwise.
fn via_label(edge: &PathEdgeDto) -> &str {
    edge.relation_type.as_deref().unwrap_or(&edge.edge_type)
}

/// Renders the neighbor set as an indented tree rooted at the anchor, using the
/// `parent` pointers each neighbor carries.
fn render_neighbors_tree(anchor: &str, neighbors: &[NeighborNodeDto]) {
    println!("{anchor}");
    if neighbors.is_empty() {
        println!("  (no neighbors)");
        return;
    }

    let mut children: HashMap<&str, Vec<&NeighborNodeDto>> = HashMap::new();
    for neighbor in neighbors {
        let parent = neighbor.parent.as_deref().unwrap_or(anchor);
        children.entry(parent).or_default().push(neighbor);
    }
    for kids in children.values_mut() {
        kids.sort_by(|a, b| a.node.canonical_id.cmp(&b.node.canonical_id));
    }

    print_children(&children, anchor, 1);
}

fn print_children(children: &HashMap<&str, Vec<&NeighborNodeDto>>, parent: &str, indent: usize) {
    let Some(kids) = children.get(parent) else {
        return;
    };
    for kid in kids {
        println!(
            "{}{} ({}) [{}]",
            "  ".repeat(indent),
            kid.node.canonical_id,
            kid.node.label,
            via_label(&kid.via),
        );
        print_children(children, &kid.node.canonical_id, indent + 1);
    }
}

/// Renders a path as a linear indented chain from source to target, annotating
/// each step with the connecting edge.
fn render_path_tree(path: &GraphPathDto) {
    let Some(source) = path.nodes.first() else {
        return;
    };
    println!("{} ({})", source.canonical_id, source.label);
    for (i, edge) in path.edges.iter().enumerate() {
        let node = &path.nodes[i + 1];
        println!(
            "{}-[{}]-> {} ({})",
            "  ".repeat(i + 1),
            via_label(edge),
            node.canonical_id,
            node.label,
        );
    }
}

/// Renders the orphan set as a flat indented list under a header naming the
/// missing relation. An empty set is an explicit `(none)`, never silent.
fn render_orphans_tree(missing: &str, orphans: &[GraphNodeDto]) {
    println!("entities missing `{missing}`:");
    if orphans.is_empty() {
        println!("  (none)");
        return;
    }
    for node in orphans {
        println!("  {} ({})", node.canonical_id, node.label);
    }
}

/// Renders the aggregate ranking as a flat list under a header naming the
/// counted relation (or `all relations`) and the direction. The server returns
/// rows already ordered by count descending; an empty set is an explicit
/// `(none)`, never silent.
fn render_aggregate_tree(relation: Option<&str>, direction: GraphDirection, entries: &[AggregateEntryDto]) {
    let relation = relation.unwrap_or("all relations");
    let dir = match direction {
        GraphDirection::In => "in",
        GraphDirection::Out => "out",
        GraphDirection::Both => "both",
    };
    println!("ranked by `{relation}` ({dir}):");
    if entries.is_empty() {
        println!("  (none)");
        return;
    }
    for entry in entries {
        println!("  {}  {} ({})", entry.count, entry.node.canonical_id, entry.node.label);
    }
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

fn parse_response<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> CliResult<T> {
    serde_json::from_slice(bytes).map_err(|e| CliError::Server {
        reason: format!("failed to parse response: {e}"),
    })
}

fn print_json(value: &impl Serialize) {
    println!("{}", serde_json::to_string_pretty(value).expect("serialize to JSON"));
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::path::Path;

    use grafeo::Value;

    use elastane_core::{Layer, LayerId, TierHierarchy, TierName};
    use elastane_engine::DatabaseManager;
    use elastane_engine::entity_fuzzy::POSSIBLE_DUPLICATE_EDGE_TYPE;

    use super::*;

    // These tests build the graph and read it back through the stack. They write edges outside a transaction, and no
    // audit entry is under test, so each one builds the stack through the manager's unaudited constructor.
    const LAYER: &str = "team";

    fn hierarchy() -> TierHierarchy {
        TierHierarchy::new(
            ["shared", "user"]
                .into_iter()
                .map(|name| TierName::new(name).unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn init_db(dir: &Path) {
        let mut manager = DatabaseManager::open_with_registry(dir, hierarchy()).unwrap();
        let id = LayerId::new(LAYER).unwrap();
        manager
            .create_layer(&id, LAYER, &TierName::new("user").unwrap(), None, &BTreeMap::new())
            .unwrap();
    }

    fn insert_entity(layer: &dyn Layer, cid: &str, name: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("name".to_owned(), Value::String(name.into()));
        props.insert("entity_type".to_owned(), Value::String("Technology".into()));
        layer.insert_node("Entity", props).unwrap();
    }

    fn insert_fact(layer: &dyn Layer, cid: &str, body: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("body".to_owned(), Value::String(body.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    fn insert_chunk(layer: &dyn Layer, cid: &str, source_file: &str, section_anchor: &str) {
        let mut props = HashMap::new();
        props.insert("canonical_id".to_owned(), Value::String(cid.into()));
        props.insert("source_directory".to_owned(), Value::String("docs".into()));
        props.insert("source_file".to_owned(), Value::String(source_file.into()));
        props.insert("section_anchor".to_owned(), Value::String(section_anchor.into()));
        layer.insert_node("Memory", props).unwrap();
    }

    #[test]
    fn require_layer_errors_on_unknown_layer() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());
        let manager = open_existing(dir.path()).unwrap();
        assert!(require_layer(&manager, "db", LAYER).is_ok());
        let err = require_layer(&manager, "db", "ghost").unwrap_err();
        assert!(matches!(err, CliError::Validation { .. }));
    }

    #[test]
    fn reject_then_list_round_trips_through_the_built_stack() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        {
            let manager = open_existing(dir.path()).unwrap();
            let stack = manager.build_unaudited_layer_stack().unwrap();
            let layer = stack.get_layer(LAYER).unwrap();
            insert_entity(layer, "e:a", "Apple");
            insert_entity(layer, "e:b", "Apricot");
            // Stored high->low: "e:b" -> "e:a".
            stack
                .insert_edge(
                    LAYER,
                    "e:b",
                    "e:a",
                    POSSIBLE_DUPLICATE_EDGE_TYPE,
                    HashMap::new(),
                    "test",
                )
                .unwrap();

            assert_eq!(
                elastane_engine::list_possible_duplicates(&stack, LAYER).unwrap().len(),
                1
            );
            elastane_engine::reject_duplicate(&stack, LAYER, "e:a", "e:b", DUPLICATES_ACTOR).unwrap();
            assert!(
                elastane_engine::list_possible_duplicates(&stack, LAYER)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn memory_kind_lists_fact_duplicate_pairs_through_the_built_stack() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_fact(layer, "fact:a", "postgres uses mvcc");
        insert_fact(layer, "fact:b", "postgres handles concurrency with mvcc");
        // Stored high->low: "fact:b" -> "fact:a".
        stack
            .insert_edge(
                LAYER,
                "fact:b",
                "fact:a",
                POSSIBLE_DUPLICATE_EDGE_TYPE,
                HashMap::new(),
                "test",
            )
            .unwrap();

        let pairs = elastane_engine::list_fact_duplicates(&stack, LAYER).unwrap();
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].high_canonical_id, "fact:b");
        assert_eq!(pairs[0].low_canonical_id, "fact:a");

        // The rendering path (kind=Memory) must not panic on a real fact pair.
        render_fact_duplicates_tree(LAYER, &pairs);
        render_fact_duplicates_tree(LAYER, &[]);
    }

    #[test]
    fn provenance_fact_traces_through_the_built_stack() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_fact(layer, "fact:a", "alice owns billing");
        insert_chunk(layer, "ingest:doc:docs:guide.md:setup", "guide.md", "setup");
        stack
            .insert_edge(
                LAYER,
                "fact:a",
                "ingest:doc:docs:guide.md:setup",
                "DERIVED_FROM",
                HashMap::new(),
                "test",
            )
            .unwrap();

        let trace = elastane_engine::trace_fact(&stack, LAYER, "fact:a").unwrap().unwrap();
        assert_eq!(trace.chunks.len(), 1);
        assert_eq!(trace.chunks[0].source_file.as_deref(), Some("guide.md"));

        // Rendering must not panic on a real trace, or on a fact with no chunks.
        render_fact_provenance_tree(&trace, 0);
        let empty = elastane_engine::FactProvenance {
            fact_canonical_id: "fact:ghost".to_owned(),
            retired_at: None,
            body: None,
            chunks: Vec::new(),
        };
        render_fact_provenance_tree(&empty, 0);
    }

    #[test]
    fn provenance_entity_traces_through_the_built_stack() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_entity(layer, "e:alice", "Alice");
        insert_fact(layer, "fact:a", "alice owns billing");
        insert_chunk(layer, "ingest:doc:docs:guide.md:setup", "guide.md", "setup");
        stack
            .insert_edge(LAYER, "fact:a", "e:alice", "MENTIONS", HashMap::new(), "test")
            .unwrap();
        stack
            .insert_edge(
                LAYER,
                "fact:a",
                "ingest:doc:docs:guide.md:setup",
                "DERIVED_FROM",
                HashMap::new(),
                "test",
            )
            .unwrap();

        let trace = elastane_engine::trace_entity(&stack, LAYER, "e:alice")
            .unwrap()
            .unwrap();
        assert_eq!(trace.facts.len(), 1);
        assert_eq!(trace.facts[0].chunks.len(), 1);

        render_entity_provenance_tree(&trace);
    }

    #[test]
    fn provenance_relation_traces_through_the_built_stack() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_entity(layer, "e:alice", "Alice");
        insert_entity(layer, "e:billing", "Billing");
        insert_fact(layer, "fact:a", "alice owns billing");
        stack
            .insert_edge(LAYER, "fact:a", "e:alice", "MENTIONS", HashMap::new(), "test")
            .unwrap();
        stack
            .insert_edge(LAYER, "fact:a", "e:billing", "MENTIONS", HashMap::new(), "test")
            .unwrap();
        let mut relates_props = HashMap::new();
        relates_props.insert("relation_type".to_owned(), Value::String("owns".into()));
        stack
            .insert_edge(LAYER, "e:alice", "e:billing", "RELATES_TO", relates_props, "test")
            .unwrap();

        let trace = elastane_engine::trace_relation(&stack, LAYER, "e:alice", "owns", "e:billing")
            .unwrap()
            .unwrap();
        assert!(trace.edge_found);
        assert_eq!(trace.candidate_facts.len(), 1);

        // Rendering must not panic on a populated trace, or on one with no
        // edge and no candidates.
        render_relation_provenance_tree(&trace);
        let empty = elastane_engine::RelationProvenance {
            source_canonical_id: "e:alice".to_owned(),
            target_canonical_id: "e:billing".to_owned(),
            relation_type: "manages".to_owned(),
            edge_found: false,
            candidate_facts: Vec::new(),
        };
        render_relation_provenance_tree(&empty);
    }

    fn insert_relates_to(stack: &elastane_engine::LayerStack, source: &str, relation_type: &str, target: &str) {
        let mut props = HashMap::new();
        props.insert("relation_type".to_owned(), Value::String(relation_type.into()));
        stack
            .insert_edge(LAYER, source, target, "RELATES_TO", props, "test")
            .unwrap();
    }

    #[test]
    fn relations_reject_then_list_round_trips_through_the_built_stack() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_entity(layer, "e:alice", "Alice");
        insert_entity(layer, "e:billing", "Billing");
        insert_relates_to(&stack, "e:alice", "owns", "e:billing");

        assert_eq!(
            elastane_engine::list_relations(&stack, LAYER, None, 50).unwrap().len(),
            1
        );
        elastane_engine::reject_relation(&stack, LAYER, "e:alice", "owns", "e:billing", RELATIONS_ACTOR).unwrap();
        assert!(
            elastane_engine::list_relations(&stack, LAYER, None, 50)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn relations_accept_confirms_a_live_relation_and_errors_on_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_entity(layer, "e:alice", "Alice");
        insert_entity(layer, "e:billing", "Billing");
        insert_relates_to(&stack, "e:alice", "owns", "e:billing");

        elastane_engine::accept_relation(&stack, LAYER, "e:alice", "owns", "e:billing").unwrap();
        let err = elastane_engine::accept_relation(&stack, LAYER, "e:alice", "manages", "e:billing").unwrap_err();
        assert!(matches!(err, elastane_engine::Error::RelationNotFound { .. }));
    }

    #[test]
    fn render_relations_tree_does_not_panic_on_empty_or_populated_sets() {
        let dir = tempfile::tempdir().unwrap();
        init_db(dir.path());

        let manager = open_existing(dir.path()).unwrap();
        let stack = manager.build_unaudited_layer_stack().unwrap();
        let layer = stack.get_layer(LAYER).unwrap();
        insert_entity(layer, "e:alice", "Alice");
        insert_entity(layer, "e:billing", "Billing");
        insert_relates_to(&stack, "e:alice", "owns", "e:billing");

        let relations = elastane_engine::list_relations(&stack, LAYER, None, 50).unwrap();
        assert_eq!(relations.len(), 1);
        render_relations_tree(LAYER, &relations);
        render_relations_tree(LAYER, &[]);
    }
}
