//! `elastane db page-decrees`: the local report of decrees left on page-owned sections.
//!
//! No writer creates a decree on an ingested or wiki page section now. The ones that exist were written before that
//! rule, or came in with a copy. A decree on a section wins its whole page, so one in a lower layer hides the version a
//! reader would otherwise get. The report lists each one with the command that clears it. It deletes nothing.

use crate::page_service::{self, DecreeVisibility, LegacyPageDecree};
use crate::{CliError, CliResult, instance, transport};

pub(crate) fn cmd_db_page_decrees(
    name: &str,
    layer_filter: Option<&str>,
    all_layers: bool,
    json: bool,
) -> CliResult<()> {
    let db_dir = instance::resolve_local_db_dir(name);
    let manager = transport::open_existing(&db_dir)?;

    let layer_ids: Vec<String> = if let Some(id) = layer_filter {
        if !manager.layer_ids().contains(&id) {
            return Err(CliError::Validation {
                reason: format!("layer `{id}` not found in database `{name}`"),
            });
        }
        vec![id.to_owned()]
    } else {
        debug_assert!(all_layers, "clap should require one of --layer or --all-layers");
        manager.layer_ids().iter().map(|s| (*s).to_owned()).collect()
    };

    let stack = manager.build_layer_stack()?;
    let decrees =
        page_service::legacy_page_decrees(&stack, &layer_ids).map_err(|reason| CliError::Server { reason })?;

    println!("{}", format_report(&decrees, json)?);
    Ok(())
}

fn visibility_label(visibility: DecreeVisibility) -> &'static str {
    match visibility {
        DecreeVisibility::Shown => "shown",
        DecreeVisibility::Hidden => "hidden",
        DecreeVisibility::Undecidable => "undecidable",
        DecreeVisibility::NoPage => "no-page",
    }
}

fn format_report(decrees: &[LegacyPageDecree], json: bool) -> CliResult<String> {
    if json {
        #[derive(serde::Serialize)]
        struct Row<'a> {
            #[serde(flatten)]
            decree: &'a LegacyPageDecree,
            remedy: String,
        }
        let rows: Vec<Row<'_>> = decrees
            .iter()
            .map(|decree| Row {
                decree,
                remedy: decree.remedy(),
            })
            .collect();
        return serde_json::to_string_pretty(&rows).map_err(|e| CliError::Server {
            reason: format!("failed to serialize page decrees as JSON: {e}"),
        });
    }

    let mut out = String::from("decrees on page-owned sections:");
    if decrees.is_empty() {
        out.push_str("\n  (none)");
    }
    for decree in decrees {
        out.push_str(&format!(
            "\n  {visibility} {strength}  {layer}  {id}\n    clear: {remedy}",
            visibility = visibility_label(decree.visibility),
            strength = decree.strength,
            layer = decree.layer,
            id = decree.canonical_id,
            remedy = decree.remedy(),
        ));
        if let Some(reason) = &decree.reason {
            out.push_str(&format!("\n    reason: {reason}"));
        }
    }
    if !decrees.is_empty() {
        out.push_str(
            "\nA hidden decree sits in a version that a read does not choose. A binding one still refuses a \
             lower-layer upsert of its section.",
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decree(visibility: DecreeVisibility, strength: &str) -> LegacyPageDecree {
        LegacyPageDecree {
            layer: "team".to_owned(),
            canonical_id: "ingest:doc:docs:g.md:rules".to_owned(),
            strength: strength.to_owned(),
            page_key: Some("ingest:doc:docs:g.md".to_owned()),
            visibility,
            reason: None,
        }
    }

    #[test]
    fn the_text_report_names_each_decree_and_how_to_clear_it() {
        let text = format_report(&[decree(DecreeVisibility::Hidden, "binding")], false).unwrap();

        assert!(
            text.contains("hidden binding  team  ingest:doc:docs:g.md:rules"),
            "{text}"
        );
        assert!(
            text.contains("clear: elastane memory clear-decree 'ingest:doc:docs:g.md:rules' --layer team"),
            "{text}"
        );
        assert!(text.contains("refuses a lower-layer upsert"), "{text}");
    }

    #[test]
    fn an_empty_report_says_none() {
        assert!(format_report(&[], false).unwrap().contains("(none)"));
        assert_eq!(format_report(&[], true).unwrap(), "[]");
    }

    #[test]
    fn the_json_report_carries_the_remedy() {
        let json = format_report(&[decree(DecreeVisibility::Shown, "advisory")], true).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed[0]["visibility"], "shown");
        assert_eq!(parsed[0]["strength"], "advisory");
        assert_eq!(
            parsed[0]["remedy"],
            "elastane memory clear-decree 'ingest:doc:docs:g.md:rules' --layer team"
        );
    }
}
