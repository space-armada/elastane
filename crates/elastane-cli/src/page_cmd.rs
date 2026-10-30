//! `elastane page`: reads over pages and the links between them.

use std::path::{Path, PathBuf};

use clap::Subcommand;

use elastane_core::LayerId;
use elastane_protocol::{PageBacklinksRequest, PageBacklinksResponse};

use crate::memory_cmd::OutputFormat;
use crate::transport::{
    BACKLINKS_UNSUPPORTED, Transport, connect_transport_with_instance, destroy_session, post_json_status,
};
use crate::{CliError, CliResult};

#[derive(Debug, Subcommand)]
pub(crate) enum PageAction {
    /// List the pages that link to a page or to one of its sections.
    Backlinks {
        /// A page key, or the ID of one of its sections. A section ID keeps only the links that resolve to it.
        target: String,

        /// Read the citing pages from this layer only. A shadowed draft counts only with it.
        #[arg(long)]
        layer: Option<String>,

        /// Cursor: the `next_after` of the previous page.
        #[arg(long)]
        after: Option<String>,

        /// Citing pages per call. Defaults to 50 and is capped at 200.
        #[arg(long)]
        limit: Option<usize>,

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

pub(crate) fn run_page(action: PageAction) -> CliResult<()> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| CliError::Server {
        reason: format!("failed to create tokio runtime: {e}"),
    })?;
    runtime.block_on(run_page_async(action))
}

async fn run_page_async(action: PageAction) -> CliResult<()> {
    let (project, instance) = extract_common(&action);
    let (transport, session_id) = connect_transport_with_instance(project, instance).await?;

    let result = match action {
        PageAction::Backlinks {
            target,
            layer,
            after,
            limit,
            output,
            ..
        } => cmd_backlinks(&transport, session_id.as_deref(), target, layer, after, limit, output).await,
    };

    if let Some(sid) = &session_id {
        destroy_session(&transport, sid).await;
    }
    result
}

fn extract_common(action: &PageAction) -> (Option<&Path>, Option<&str>) {
    match action {
        PageAction::Backlinks { project, instance, .. } => (project.as_deref(), instance.as_deref()),
    }
}

async fn cmd_backlinks(
    transport: &Transport,
    session_id: Option<&str>,
    target: String,
    layer: Option<String>,
    after: Option<String>,
    limit: Option<usize>,
    output: OutputFormat,
) -> CliResult<()> {
    let layer_id = layer
        .map(|s| {
            LayerId::new(&s).map_err(|e| CliError::Validation {
                reason: format!("invalid --layer: {e}"),
            })
        })
        .transpose()?;
    let request = PageBacklinksRequest {
        target,
        layer_id,
        after,
        limit,
    };
    let bytes = post_json_status(transport, "/page/backlinks", &request, session_id)
        .await
        .map_err(|failure| CliError::Server {
            reason: if failure.route_missing {
                BACKLINKS_UNSUPPORTED.to_owned()
            } else {
                failure.message
            },
        })?;
    let response: PageBacklinksResponse = serde_json::from_slice(&bytes).map_err(|e| CliError::Server {
        reason: format!("failed to parse response: {e}"),
    })?;

    match output {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&response).expect("serialize to JSON")
        ),
        OutputFormat::Jsonl => {
            for row in &response.rows {
                println!("{}", serde_json::to_string(row).expect("serialize to JSON"));
            }
        }
        OutputFormat::Table => print_backlinks_table(&response),
    }
    Ok(())
}

/// One line per entry, with the citing page repeated, then the cursor and the footer on stderr.
fn print_backlinks_table(response: &PageBacklinksResponse) {
    let headers = ["CITING PAGE", "SECTION", "KIND", "MATCH", "STATUS", "STALE", "RAW"];
    let rows: Vec<Vec<String>> = response
        .rows
        .iter()
        .flat_map(|row| {
            row.entries.iter().map(|entry| {
                vec![
                    row.page_key.clone(),
                    entry.section.clone(),
                    entry.kind.clone(),
                    entry.match_kind.clone().unwrap_or_default(),
                    entry.status.clone(),
                    if entry.probably_stale { "yes" } else { "" }.to_owned(),
                    entry.raw.replace('\n', " "),
                ]
            })
        })
        .collect();
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| rows.iter().map(|r| r[i].len()).chain([h.len()]).max().unwrap_or(0))
        .collect();
    let line = |cells: Vec<&str>| {
        let padded: Vec<String> = cells
            .iter()
            .enumerate()
            .map(|(i, cell)| format!("{cell:<width$}", width = widths[i]))
            .collect();
        println!("{}", padded.join("  ").trim_end());
    };
    line(headers.to_vec());
    if rows.is_empty() {
        println!("(no results)");
    }
    for row in &rows {
        line(row.iter().map(String::as_str).collect());
    }
    if !response.target_live {
        eprintln!("\nNo visible layer holds the page live. The rows are the links that name its key.");
    }
    if response.predecessors_truncated {
        eprintln!(
            "\nThe walk over replaced pages hit its bound, so a link to an older name of this page may be missing."
        );
    }
    if response.entries_withheld > 0 {
        eprintln!(
            "\n{} links could name this page but could not be resolved, so they are not listed.",
            response.entries_withheld
        );
    }
    if response.sections_without_cites > 0 {
        eprintln!(
            "\n{} sections carry no `cites` list, so their links are unknown. A full re-ingest adds it.",
            response.sections_without_cites
        );
    }
    match &response.next_after {
        Some(cursor) => eprintln!("\nMore pages. Pass --after {cursor}"),
        None => eprintln!("\n{} citing page(s)", response.rows.len()),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::{Cli, Command};

    fn page_action(args: &[&str]) -> Result<PageAction, clap::Error> {
        let mut argv = vec!["elastane", "page"];
        argv.extend_from_slice(args);
        Cli::try_parse_from(argv).map(|cli| match cli.command {
            Command::Page { action } => action,
            _ => panic!("expected a page command"),
        })
    }

    #[test]
    fn backlinks_takes_a_target_and_the_paging_flags() {
        let PageAction::Backlinks {
            target,
            layer,
            after,
            limit,
            ..
        } = page_action(&[
            "backlinks",
            "ingest:doc:docs:guide.md",
            "--layer",
            "alice",
            "--after",
            "k",
            "--limit",
            "5",
        ])
        .unwrap();
        assert_eq!(target, "ingest:doc:docs:guide.md");
        assert_eq!(
            (layer.as_deref(), after.as_deref(), limit),
            (Some("alice"), Some("k"), Some(5))
        );
    }

    #[test]
    fn backlinks_needs_a_target() {
        assert!(page_action(&["backlinks"]).is_err());
    }
}
