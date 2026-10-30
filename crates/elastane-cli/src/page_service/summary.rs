//! The one-line summary of a page, cut from its frontmatter or its first prose paragraph.
//!
//! These are pure text functions. The page service reads the chunks and decides which text to pass.

/// The most sections of a page that the paragraph search reads.
pub(super) const SUMMARY_MAX_SECTIONS: usize = 8;

/// The most characters a summary line holds.
pub(super) const SUMMARY_MAX_CHARS: usize = 200;

/// Where a page's summary line came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SummarySource {
    FrontmatterSummary,
    FrontmatterDescription,
    FirstParagraph,
}

impl SummarySource {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::FrontmatterSummary => "frontmatter.summary",
            Self::FrontmatterDescription => "frontmatter.description",
            Self::FirstParagraph => "first_paragraph",
        }
    }
}

/// The text of a summary and its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Summary {
    pub text: String,
    pub source: SummarySource,
}

/// Collapses every run of whitespace to one space and cuts the result to [`SUMMARY_MAX_CHARS`].
///
/// A cut falls on a character boundary, at the last word boundary when the kept text has one. Returns `None` when
/// nothing is left.
pub(super) fn cut_line(text: &str) -> Option<String> {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let Some((end, _)) = collapsed.char_indices().nth(SUMMARY_MAX_CHARS) else {
        return Some(collapsed);
    };
    let kept = &collapsed[..end];
    // The cut already falls between two words, so the last word is whole.
    if collapsed[end..].starts_with(' ') {
        return Some(kept.to_owned());
    }
    let cut = match kept.rfind(' ') {
        Some(space) if space > 0 => &kept[..space],
        _ => kept,
    };
    Some(cut.trim_end().to_owned())
}

/// A fence opener: the fence character and the length of its run.
fn fence_open(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start();
    let ch = trimmed.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let run = trimmed.chars().take_while(|c| *c == ch).count();
    (run >= 3).then_some((ch, run))
}

fn fence_close(line: &str, ch: char, open_run: usize) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && trimmed.chars().all(|c| c == ch) && trimmed.chars().count() >= open_run
}

fn is_list_item(line: &str) -> bool {
    let line = line.trim_start();
    if let Some(rest) = line.strip_prefix(['-', '*', '+']) {
        return rest.starts_with(' ') || rest.starts_with('\t');
    }
    let digits = line.chars().take_while(char::is_ascii_digit).count();
    digits > 0
        && line[digits..]
            .strip_prefix(['.', ')'])
            .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('\t'))
}

fn is_table_separator(line: &str) -> bool {
    let line = line.trim();
    line.contains('-') && line.contains('|') && line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn is_thematic_break(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.len() >= 3
        && ['-', '*', '_']
            .iter()
            .any(|marker| compact.chars().all(|c| c == *marker))
}

fn is_reference_definition(line: &str) -> bool {
    line.strip_prefix('[')
        .and_then(|rest| rest.split_once("]:"))
        .is_some_and(|(label, _)| !label.is_empty() && !label.contains(']'))
}

/// The paragraph that the block makes, or `None` when the block is a list, fence, indented code, table, HTML block,
/// heading, image or badge line, link definition or thematic break.
fn prose_of(block: &[&str]) -> Option<String> {
    let first = block.first()?;
    if first.starts_with("    ") || first.starts_with('\t') {
        return None;
    }
    let head = first.trim_start();
    let skipped = head.starts_with("```")
        || head.starts_with("~~~")
        || head.starts_with('#')
        || head.starts_with('<')
        || head.starts_with('|')
        || head.starts_with("![")
        || head.starts_with("[![")
        || is_list_item(head)
        || is_thematic_break(head)
        || is_reference_definition(head)
        || block.iter().skip(1).any(|line| is_table_separator(line));
    if skipped {
        return None;
    }
    let text = block.iter().map(|line| line.trim()).collect::<Vec<_>>().join(" ");
    Some(text)
}

/// The first prose paragraph of `text`: the first blank-line-delimited block that is not a list, fence, table, HTML
/// block, heading, or image or badge line. The result is not yet cut.
pub(super) fn first_paragraph(text: &str) -> Option<String> {
    let mut block: Vec<&str> = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for line in text.lines() {
        if let Some((ch, run)) = fence {
            if fence_close(line, ch, run) {
                fence = None;
            }
            continue;
        }
        if line.trim().is_empty() {
            if let Some(found) = prose_of(&block) {
                return Some(found);
            }
            block.clear();
            continue;
        }
        if let Some(opened) = fence_open(line) {
            // A fence ends a paragraph before it. The fence block itself is never prose.
            if let Some(found) = prose_of(&block) {
                return Some(found);
            }
            block.clear();
            block.push(line);
            fence = Some(opened);
            continue;
        }
        block.push(line);
    }
    prose_of(&block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_prose_block_is_the_paragraph() {
        let text = "![badge](x.svg)\n\n- a list\n- of items\n\nThe real\nparagraph.\n\nLater.";
        assert_eq!(first_paragraph(text).as_deref(), Some("The real paragraph."));
    }

    #[test]
    fn fences_tables_html_headings_and_definitions_are_skipped() {
        let text = "```sh\nrun it\n\nstill code\n```\n\n| a | b |\n|---|---|\n\n<div>x</div>\n\n## Sub\n\n[ref]: http://x\n\n---\n\nProse.";
        assert_eq!(first_paragraph(text).as_deref(), Some("Prose."));
    }

    #[test]
    fn a_table_without_a_leading_pipe_is_skipped() {
        let text = "a | b\n--|--\n1 | 2\n\nProse.";
        assert_eq!(first_paragraph(text).as_deref(), Some("Prose."));
    }

    #[test]
    fn a_numbered_list_and_an_indented_code_block_are_skipped() {
        let text = "1. one\n2. two\n\n    code\n\n3.14 is pi.";
        assert_eq!(first_paragraph(text).as_deref(), Some("3.14 is pi."));
    }

    #[test]
    fn a_fence_interrupts_a_paragraph() {
        let text = "Intro line\n```\ncode\n\nmore\n```\nAfter.";
        assert_eq!(first_paragraph(text).as_deref(), Some("Intro line"));
    }

    #[test]
    fn a_page_of_no_prose_has_no_paragraph() {
        assert_eq!(first_paragraph("- a\n- b\n\n```\nx\n```\n"), None);
        assert_eq!(first_paragraph(""), None);
    }

    #[test]
    fn a_short_line_is_collapsed_and_kept() {
        assert_eq!(cut_line("  one \n two\tthree ").as_deref(), Some("one two three"));
        assert_eq!(cut_line("  \n "), None);
    }

    #[test]
    fn a_long_line_is_cut_at_the_last_word_boundary() {
        let words = "word ".repeat(60);
        let cut = cut_line(&words).unwrap();
        assert!(cut.chars().count() <= SUMMARY_MAX_CHARS);
        assert!(cut.ends_with("word"), "{cut}");
        // The cut left no partial word.
        assert!(cut.split(' ').all(|w| w == "word"));
    }

    #[test]
    fn a_cut_that_lands_between_two_words_keeps_the_last_whole_word() {
        let line = format!("{}wordx tail", "word ".repeat(39));
        let cut = cut_line(&line).unwrap();
        assert_eq!(cut.chars().count(), SUMMARY_MAX_CHARS);
        assert!(cut.ends_with("wordx"), "{cut}");
    }

    #[test]
    fn a_long_word_is_cut_on_a_character_boundary() {
        let word = "é".repeat(SUMMARY_MAX_CHARS + 20);
        let cut = cut_line(&word).unwrap();
        assert_eq!(cut.chars().count(), SUMMARY_MAX_CHARS);
    }

    #[test]
    fn a_line_of_exactly_the_limit_is_not_cut() {
        let line = "a".repeat(SUMMARY_MAX_CHARS);
        assert_eq!(cut_line(&line).as_deref(), Some(line.as_str()));
    }
}
