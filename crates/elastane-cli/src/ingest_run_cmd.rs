//! `elastane ingest-runs` — read-only inspection of persisted ingestion runs.
//!
//! A data-plane command in the noun-grouped `*_cmd` shape: it connects through
//! the standard transport and reads run summaries server-side via the shared
//! `LayerStack` read path, so the same `read_scope` and `retired_at` filters as
//! search apply. Each summary carries the run's invocation provenance and its
//! compact outcome report (created / updated / unchanged counts plus the bounded
//! secret-rejected exception list).

use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use serde::Serialize;

use elastane_core::LayerId;
use elastane_protocol::{IngestionRunListRequest, IngestionRunListResponse, IngestionRunSummary};

use crate::transport::{Transport, connect_transport_with_instance, destroy_session, post_json};
use crate::{CliError, CliResult};

// ---------------------------------------------------------------------------
// Output format
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub(crate) enum OutputFormat {
    #[default]
    Table,
    Json,
    Jsonl,
}

// ---------------------------------------------------------------------------
// Subcommand definitions
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
pub(crate) enum IngestRunAction {
    /// List ingestion runs with their outcome reports.
    List {
        /// Maximum number of runs to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Cursor: canonical ID of the last run on the previous page.
        #[arg(long)]
        after: Option<String>,

        /// Restrict to a specific layer.
        #[arg(long)]
        layer: Option<String>,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override (e.g. local://slug, https://host:port).
        #[arg(short, long)]
        instance: Option<String>,
    },

    /// Show a single ingestion run by UUID, including its exception list.
    Show {
        /// Run UUID to show.
        run_uuid: String,

        /// Output format.
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Table)]
        output: OutputFormat,

        /// Path to .elastane.toml for project context.
        #[arg(short, long)]
        project: Option<PathBuf>,

        /// Instance URI override.
        #[arg(short, long)]
        instance: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

pub(crate) fn run_ingest_runs(action: IngestRunAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_ingest_runs_async(action))
}

async fn run_ingest_runs_async(action: IngestRunAction) -> CliResult<()> {
    let (project, instance) = extract_common(&action);
    let (transport, session_id) = connect_transport_with_instance(project, instance).await?;

    let result = match action {
        IngestRunAction::List {
            limit,
            after,
            layer,
            output,
            ..
        } => cmd_list(&transport, session_id.as_deref(), limit, after, layer, output).await,
        IngestRunAction::Show { run_uuid, output, .. } => {
            cmd_show(&transport, session_id.as_deref(), &run_uuid, output).await
        }
    };

    if let Some(sid) = &session_id {
        destroy_session(&transport, sid).await;
    }

    result
}

/// Extract the common `--project` and `--instance` fields from any variant.
fn extract_common(action: &IngestRunAction) -> (Option<&Path>, Option<&str>) {
    match action {
        IngestRunAction::List { project, instance, .. } | IngestRunAction::Show { project, instance, .. } => {
            (project.as_deref(), instance.as_deref())
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn cmd_list(
    transport: &Transport,
    session_id: Option<&str>,
    limit: usize,
    after: Option<String>,
    layer: Option<String>,
    output: OutputFormat,
) -> CliResult<()> {
    let request = IngestionRunListRequest {
        layer_id: layer.map(|s| LayerId::new(&s).unwrap()),
        run_uuid: None,
        limit: Some(limit),
        after,
    };
    let response = fetch(transport, session_id, &request).await?;

    match output {
        OutputFormat::Json => print_json(&response),
        OutputFormat::Jsonl => {
            for run in &response.runs {
                print_json_line(run);
            }
        }
        OutputFormat::Table => {
            print_summary_table(&response.runs);
            eprintln!(
                "\nShowing {} run(s){}",
                response.runs.len(),
                if response.has_more { " (more available)" } else { "" },
            );
        }
    }
    Ok(())
}

async fn cmd_show(
    transport: &Transport,
    session_id: Option<&str>,
    run_uuid: &str,
    output: OutputFormat,
) -> CliResult<()> {
    let request = IngestionRunListRequest {
        layer_id: None,
        run_uuid: Some(run_uuid.to_owned()),
        limit: None,
        after: None,
    };
    let response = fetch(transport, session_id, &request).await?;

    if response.runs.is_empty() {
        return Err(CliError::Server {
            reason: format!("no ingestion run found for run_uuid {run_uuid}"),
        });
    }

    match output {
        OutputFormat::Json | OutputFormat::Jsonl => print_json(&response.runs),
        OutputFormat::Table => {
            for run in &response.runs {
                print_run_detail(run);
            }
        }
    }
    Ok(())
}

async fn fetch(
    transport: &Transport,
    session_id: Option<&str>,
    request: &IngestionRunListRequest,
) -> CliResult<IngestionRunListResponse> {
    let bytes = post_json(transport, "/ingest/runs/list", request, session_id)
        .await
        .map_err(|msg| CliError::Server { reason: msg })?;
    parse_response(&bytes)
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn print_summary_table(runs: &[IngestionRunSummary]) {
    let headers = &[
        "RUN_UUID",
        "LAYER",
        "STARTED_MS",
        "CREATED",
        "UPDATED",
        "UNCHANGED",
        "EXCEPTIONS",
    ];
    let rows: Vec<Vec<String>> = runs
        .iter()
        .map(|r| {
            vec![
                r.run_uuid.clone(),
                r.layer_id.as_str().to_owned(),
                r.started_at.to_string(),
                r.report.created.to_string(),
                r.report.updated.to_string(),
                r.report.unchanged.to_string(),
                exceptions_cell(r),
            ]
        })
        .collect();
    print_table(headers, &rows);
}

/// `total` exceptions, marking truncation when the retained list is shorter.
fn exceptions_cell(run: &IngestionRunSummary) -> String {
    if run.report.exceptions_truncated {
        format!("{} (truncated)", run.report.total_exceptions)
    } else {
        run.report.total_exceptions.to_string()
    }
}

fn print_run_detail(run: &IngestionRunSummary) {
    println!("run_uuid:   {}", run.run_uuid);
    println!("layer:      {}", run.layer_id.as_str());
    println!("started_ms: {}", run.started_at);
    println!(
        "operator:   {} ({})",
        run.operator_identity, run.operator_identity_source
    );
    if let Some(ref rev) = run.source_repo_revision {
        println!("revision:   {rev}");
    }
    println!("argv:       {}", run.argv.join(" "));
    println!(
        "outcomes:   created={} updated={} unchanged={}",
        run.report.created, run.report.updated, run.report.unchanged
    );
    println!("exceptions: {}", exceptions_cell(run));

    if run.report.exceptions.is_empty() {
        return;
    }
    let headers = &["KIND", "SOURCE", "RULE", "OFFSET", "CONTEXT"];
    let rows: Vec<Vec<String>> = run
        .report
        .exceptions
        .iter()
        .map(|e| {
            vec![
                e.kind.clone(),
                e.source.clone().unwrap_or_else(|| "-".to_owned()),
                e.rule_id.clone().unwrap_or_else(|| "-".to_owned()),
                e.offset.map(|o| o.to_string()).unwrap_or_else(|| "-".to_owned()),
                e.context.clone().unwrap_or_else(|| "-".to_owned()),
            ]
        })
        .collect();
    print_table(headers, &rows);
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

fn print_json_line(value: &impl Serialize) {
    println!("{}", serde_json::to_string(value).expect("serialize to JSON"));
}

fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    let ncols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < ncols {
                widths[i] = widths[i].max(cell.len());
            }
        }
    }

    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            print!("  ");
        }
        print!("{h:<width$}", width = widths[i]);
    }
    println!();

    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i >= ncols {
                break;
            }
            if i > 0 {
                print!("  ");
            }
            print!("{cell:<width$}", width = widths[i]);
        }
        println!();
    }

    if rows.is_empty() {
        println!("(no results)");
    }
}
