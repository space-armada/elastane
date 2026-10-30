//! Page-link extraction: the `cites` entries a section carries.
//!
//! A link between pages is recorded on the section that holds it, as one structured entry in the `cites` caller key.
//! Ingest writes the key at chunking time, and the page write service writes it for agent-written pages. Both call
//! [`extract_links`], so one grammar serves every writer.
//!
//! Three syntaxes yield entries, all read from the section's raw markdown and never from the enriched body:
//!
//! - `elastane:{page_key}:{section_anchor}` links are `kind: cite`. The shared mint-and-parse module reads the address.
//! - Relative `.md` links, `[text](other.md#frag)`, are `kind: link` with `syntax: md`.
//! - Wiki-links, `[[x]]`, `[[x|alias]]` and `[[x#frag]]`, are `kind: link` with `syntax: wiki`.
//!
//! Extraction is code-aware. A link in a code fence or an inline code span is not a link. A `.md` link's target
//! depends only on the citing file's own path coordinate, so a re-ingest of a changed file and a bulk run write the same
//! entry. A wiki-link keeps its target as written, because mapping it to a page needs the other pages.
//!
//! Callers pass raw text. A caller that scans for secrets first, as the page write service does, passes the redacted
//! text, so an entry never carries bytes the body policy removed.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::OnceLock;

use elastane_core::{mint_doc_page_key, normalize_relative_path, parse_section_id};
use pulldown_cmark::{BrokenLink, CowStr, Event, Options, Parser, Tag, TagEnd};
use regex::Regex;
use serde_json::{Value, json};

/// The chunk metadata key holding a section's link entries, as a list of maps.
pub(crate) const CITES_KEY: &str = "cites";

/// Whether a stored `cites` value is a list, even an empty one.
///
/// A chunk with a list was extracted, and one without was written before links were or by a client that does not write
/// them.
pub(crate) fn carries_cites(value: Option<&grafeo::Value>) -> bool {
    matches!(value, Some(grafeo::Value::List(_)))
}

/// The scheme of a citation link.
const CITE_SCHEME: &str = "elastane:";

/// What a link says about its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LinkKind {
    /// A citation of a section, by an `elastane:` address.
    Cite,
    /// A link to a page, by a `.md` path or a wiki name.
    Link,
}

impl LinkKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Cite => "cite",
            Self::Link => "link",
        }
    }
}

/// How the link was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum LinkSyntax {
    /// A markdown link, `[text](dest)`.
    Md,
    /// A wiki-link, `[[x]]`.
    Wiki,
}

impl LinkSyntax {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Md => "md",
            Self::Wiki => "wiki",
        }
    }
}

/// One link in a section's `cites` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinkEntry {
    pub kind: LinkKind,
    pub syntax: LinkSyntax,
    /// A page key for a `cite` and a path-form `.md` link, and the name as written for a wiki-link. `None` when the
    /// link names no page the citing file can reach: a malformed address, a path above the root, a citer with no path.
    pub target: Option<String>,
    /// The link as written in the section.
    pub raw: String,
    /// The section anchor for a `cite`, and the heading fragment for a `link`.
    pub fragment: Option<String>,
}

impl LinkEntry {
    /// The stored form: all five keys, with JSON null for an absent one.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "kind": self.kind.as_str(),
            "syntax": self.syntax.as_str(),
            "target": self.target,
            "raw": self.raw,
            "fragment": self.fragment,
        })
    }
}

/// A malformed `elastane:` address, refused in [`Mode::Strict`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed citation `{raw}`: expected `elastane:` followed by a page key, `:` and a section anchor")]
pub(crate) struct LinkError {
    pub raw: String,
}

/// What to do with a malformed `elastane:` address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Keep the link as an entry with no target. One document that explains the syntax cannot stop a corpus.
    Ingest,
    /// Refuse it. The page write service uses this mode, so an agent learns of its own typo.
    Strict,
}

/// The citing file's path coordinate, which the target of a relative `.md` link depends on.
///
/// The default citer has no path, as a connector page or an agent-written page has none. Its `.md` links get no target.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Citer<'a> {
    path: Option<(&'a str, &'a str)>,
}

impl<'a> Citer<'a> {
    /// A citer at `relative_path` under the page key's first segment `source_dir`.
    ///
    /// Either one empty means the citer has no path, as for a connector page.
    pub(crate) fn at_path(source_dir: &'a str, relative_path: &'a str) -> Self {
        let path = (!source_dir.is_empty() && !relative_path.is_empty()).then_some((source_dir, relative_path));
        Self { path }
    }
}

/// The reference-style link definitions of one document, by folded label.
///
/// A definition usually sits in the document's last section, while the links that use it sit in earlier ones. Each
/// section parses on its own, so this carries the definitions across.
#[derive(Debug, Default)]
pub(crate) struct RefDefs(HashMap<String, String>);

impl RefDefs {
    pub(crate) fn none() -> Self {
        Self::default()
    }

    /// Collect the definitions in `sections`, the raw content of a document's sections in order.
    pub(crate) fn from_sections<'a>(sections: impl IntoIterator<Item = &'a str>) -> Self {
        let text = sections.into_iter().collect::<Vec<_>>().join("\n\n");
        let parser = Parser::new(&text);
        let defs = parser
            .reference_definitions()
            .iter()
            .map(|(label, def)| (fold_label(label), def.dest.to_string()))
            .collect();
        Self(defs)
    }

    fn lookup(&self, label: &str) -> Option<&str> {
        self.0.get(&fold_label(label)).map(String::as_str)
    }
}

/// The reference label comparison of CommonMark: whitespace collapsed and case folded.
fn fold_label(label: &str) -> String {
    label.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The links in `raw`, in source order, with exact duplicates dropped.
///
/// `defs` resolves reference-style links whose definition sits outside `raw`. Pass [`RefDefs::none`] when `raw` is the
/// whole text. An error comes back only in [`Mode::Strict`], for the first malformed `elastane:` address.
// Both writers read per chunk through `extract_links_in_slices`. This is the entry point for one whole text.
#[allow(dead_code)]
pub(crate) fn extract_links(
    raw: &str,
    citer: Citer<'_>,
    defs: &RefDefs,
    mode: Mode,
) -> Result<Vec<LinkEntry>, LinkError> {
    let whole = Range {
        start: 0,
        end: raw.len(),
    };
    let mut slices = extract_links_in_slices(raw, std::slice::from_ref(&whole), citer, defs, mode)?;
    Ok(slices.swap_remove(0))
}

/// The links in `raw`, grouped by which of `slices` holds the start of each link.
///
/// `raw` is parsed once, so a fence or a link that spans a boundary between two slices is read whole. A link belongs to
/// the slice it starts in, and a link starting between slices belongs to none. The result has one list per slice, each in
/// source order with exact duplicates dropped. A slice is a byte range of `raw`, such as the raw tail of one chunk of a
/// split section.
pub(crate) fn extract_links_in_slices(
    raw: &str,
    slices: &[Range<usize>],
    citer: Citer<'_>,
    defs: &RefDefs,
    mode: Mode,
) -> Result<Vec<Vec<LinkEntry>>, LinkError> {
    let resolve_broken = |link: BrokenLink<'_>| -> Option<(CowStr<'_>, CowStr<'_>)> {
        defs.lookup(&link.reference)
            .map(|dest| (CowStr::from(dest.to_owned()), CowStr::from(String::new())))
    };
    let parser = Parser::new_with_broken_link_callback(raw, Options::empty(), Some(resolve_broken));

    // Wiki-links are read from the source, outside what the parser calls code, images or HTML, because the parser
    // splits `[[x]]` into several text events. Reading the source also keeps an escaped `\[\[x\]\]` text.
    let mut markdown: Vec<(Range<usize>, LinkEntry)> = Vec::new();
    let mut excluded: Vec<Range<usize>> = Vec::new();
    let mut code_depth = 0usize;
    let mut image_depth = 0usize;
    for (event, range) in parser.into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(_)) => {
                code_depth += 1;
                excluded.push(range);
            }
            Event::End(TagEnd::CodeBlock) => code_depth = code_depth.saturating_sub(1),
            Event::Start(Tag::Image { .. }) => {
                image_depth += 1;
                excluded.push(range);
            }
            Event::End(TagEnd::Image) => image_depth = image_depth.saturating_sub(1),
            Event::Code(_) | Event::Html(_) | Event::InlineHtml(_) => excluded.push(range),
            Event::Start(Tag::Link { dest_url, .. }) if code_depth == 0 && image_depth == 0 => {
                let source = raw.get(range.clone()).unwrap_or_default();
                if let Some(entry) = markdown_entry(&dest_url, source, citer, mode)? {
                    markdown.push((range, entry));
                }
            }
            _ => {}
        }
    }

    let wiki: Vec<(Range<usize>, LinkEntry)> = wiki_shape()
        .captures_iter(raw)
        .filter_map(|caps| {
            let whole = caps.get(0)?;
            let range = whole.range();
            let in_code = excluded.iter().any(|e| e.start < range.end && range.start < e.end);
            (!in_code).then(|| wiki_entry(&caps).map(|entry| (range, entry)))?
        })
        .collect();
    // The `[x]` inside `[[x]]` is a shortcut reference when `[x]` is defined. The wiki-link wins.
    markdown.retain(|(range, _)| !wiki.iter().any(|(w, _)| w.start <= range.start && range.end <= w.end));

    let mut found: Vec<(usize, LinkEntry)> = markdown
        .into_iter()
        .chain(wiki)
        .map(|(range, entry)| (range.start, entry))
        .collect();
    found.sort_by_key(|(start, _)| *start);

    let mut grouped: Vec<Vec<LinkEntry>> = vec![Vec::new(); slices.len()];
    for (start, entry) in found {
        if let Some(n) = slices.iter().position(|s| s.start <= start && start < s.end)
            && !grouped[n].contains(&entry)
        {
            grouped[n].push(entry);
        }
    }
    Ok(grouped)
}

/// The entry of one markdown link, or `None` when the link is not a page link.
///
/// External links, links to the same page, and links to anything but a `.md` file are not page links.
fn markdown_entry(dest: &str, source: &str, citer: Citer<'_>, mode: Mode) -> Result<Option<LinkEntry>, LinkError> {
    let dest = dest.trim();
    if dest
        .get(..CITE_SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(CITE_SCHEME))
    {
        return cite_entry(&dest[CITE_SCHEME.len()..], source, mode).map(Some);
    }
    // A scheme, a protocol-relative URL, a same-page fragment or nothing at all.
    if dest.is_empty() || dest.starts_with('#') || dest.starts_with("//") || has_scheme(dest) {
        return Ok(None);
    }
    let (path, fragment) = match dest.split_once('#') {
        Some((path, fragment)) => (path, Some(fragment).filter(|f| !f.is_empty())),
        None => (dest, None),
    };
    let path = path.split('?').next().unwrap_or(path);
    if !path.to_ascii_lowercase().ends_with(".md") {
        return Ok(None);
    }
    let path = percent_decode(path);
    let target = citer.path.and_then(|(source_dir, relative_path)| {
        let relative = normalize_relative_path(relative_path, &path)?;
        mint_doc_page_key(source_dir, &relative).ok()
    });
    Ok(Some(LinkEntry {
        kind: LinkKind::Link,
        syntax: LinkSyntax::Md,
        target,
        raw: source.to_owned(),
        fragment: fragment.map(str::to_owned),
    }))
}

/// The entry of one `elastane:` citation. `address` is what follows the scheme.
fn cite_entry(address: &str, source: &str, mode: Mode) -> Result<LinkEntry, LinkError> {
    match parse_section_id(address) {
        Some(section) => Ok(LinkEntry {
            kind: LinkKind::Cite,
            syntax: LinkSyntax::Md,
            target: Some(section.page_key.to_owned()),
            raw: source.to_owned(),
            // A sub-chunk's `#hash` is never part of an address.
            fragment: Some(section.anchor.to_owned()),
        }),
        None if mode == Mode::Strict => Err(LinkError { raw: source.to_owned() }),
        None => Ok(LinkEntry {
            kind: LinkKind::Cite,
            syntax: LinkSyntax::Md,
            target: None,
            raw: source.to_owned(),
            fragment: None,
        }),
    }
}

/// Whether `dest` starts with a URL scheme, `mailto:` or `https:` for example.
fn has_scheme(dest: &str) -> bool {
    let Some((scheme, _)) = dest.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Decode `%XX` escapes, as a file name with a space is written in a link. Anything that is not a valid escape, or
/// decodes to invalid UTF-8, stays as written.
pub(crate) fn percent_decode(text: &str) -> String {
    if !text.contains('%') {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Some(byte) = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

/// The shape of a wiki-link on one line.
fn wiki_shape() -> &'static Regex {
    static WIKI: OnceLock<Regex> = OnceLock::new();
    WIKI.get_or_init(|| Regex::new(r"\[\[([^\[\]\n]+)\]\]").expect("static wiki-link shape"))
}

/// The entry of one wiki-link match, or `None` when it names no page.
fn wiki_entry(caps: &regex::Captures<'_>) -> Option<LinkEntry> {
    let inner = &caps[1];
    // `[[x|alias]]` shows `alias`, and `[[x#frag]]` names a heading of `x`.
    let name = inner.split_once('|').map_or(inner, |(name, _)| name);
    let (target, fragment) = match name.split_once('#') {
        Some((target, fragment)) => (target, Some(fragment.trim()).filter(|f| !f.is_empty())),
        None => (name, None),
    };
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    Some(LinkEntry {
        kind: LinkKind::Link,
        syntax: LinkSyntax::Wiki,
        target: Some(target.to_owned()),
        raw: caps[0].to_owned(),
        fragment: fragment.map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "@repo/github.com/org/web";

    fn links(raw: &str) -> Vec<LinkEntry> {
        extract_links(
            raw,
            Citer::at_path(REPO, "docs/guide.md"),
            &RefDefs::none(),
            Mode::Ingest,
        )
        .unwrap()
    }

    fn md_link(target: Option<&str>, raw: &str, fragment: Option<&str>) -> LinkEntry {
        LinkEntry {
            kind: LinkKind::Link,
            syntax: LinkSyntax::Md,
            target: target.map(str::to_owned),
            raw: raw.to_owned(),
            fragment: fragment.map(str::to_owned),
        }
    }

    #[test]
    fn a_relative_md_link_targets_the_path_form_page_key() {
        assert_eq!(
            links("See [setup](setup.md) and [api](../api/index.md)."),
            vec![
                md_link(
                    Some("ingest:doc:@repo/github.com/org/web:docs/setup.md"),
                    "[setup](setup.md)",
                    None
                ),
                md_link(
                    Some("ingest:doc:@repo/github.com/org/web:api/index.md"),
                    "[api](../api/index.md)",
                    None
                ),
            ]
        );
    }

    #[test]
    fn a_root_relative_link_resolves_from_the_corpus_root() {
        let entries = links("[x](/top.md)");
        assert_eq!(
            entries[0].target.as_deref(),
            Some("ingest:doc:@repo/github.com/org/web:top.md")
        );
    }

    #[test]
    fn the_query_is_stripped_and_the_fragment_kept() {
        let entries = links("[x](other.md?v=1#set-up)");
        assert_eq!(
            entries,
            vec![md_link(
                Some("ingest:doc:@repo/github.com/org/web:docs/other.md"),
                "[x](other.md?v=1#set-up)",
                Some("set-up"),
            )]
        );
    }

    #[test]
    fn an_encoded_path_is_decoded_into_the_key() {
        let entries = links("[x](my%20notes.md)");
        assert_eq!(
            entries[0].target.as_deref(),
            Some("ingest:doc:@repo/github.com/org/web:docs/my notes.md")
        );
        // A stray percent sign is left as written.
        let entries = links("[x](100%.md)");
        assert_eq!(
            entries[0].target.as_deref(),
            Some("ingest:doc:@repo/github.com/org/web:docs/100%.md")
        );
    }

    #[test]
    fn a_path_above_the_root_keeps_the_link_with_no_target() {
        let entries = links("[x](../../escape.md)");
        assert_eq!(entries, vec![md_link(None, "[x](../../escape.md)", None)]);
    }

    #[test]
    fn a_colon_in_the_path_keeps_the_link_with_no_target() {
        let entries = links("[x](a:b.md)");
        // `a:b.md` reads as a scheme, so it is not a page link at all.
        assert!(entries.is_empty());
        let entries = links("[x](dir/a%3Ab.md)");
        assert_eq!(entries, vec![md_link(None, "[x](dir/a%3Ab.md)", None)]);
    }

    #[test]
    fn a_citer_with_no_path_keeps_md_links_with_no_target() {
        let entries = extract_links("[x](other.md)", Citer::default(), &RefDefs::none(), Mode::Ingest).unwrap();
        assert_eq!(entries, vec![md_link(None, "[x](other.md)", None)]);
        let entries = extract_links("[x](other.md)", Citer::at_path("", ""), &RefDefs::none(), Mode::Ingest).unwrap();
        assert_eq!(entries, vec![md_link(None, "[x](other.md)", None)]);
    }

    #[test]
    fn external_same_page_image_and_non_md_links_are_not_page_links() {
        let raw = "[a](https://example.com/x.md) [b](mailto:a@b.com) [c](#intro) [d](//host/x.md) \
                   [e](logo.png) [f](data.csv) [g]() ![h](pic.md)";
        assert_eq!(links(raw), Vec::new());
    }

    #[test]
    fn a_link_in_code_is_not_a_link() {
        let raw =
            "```\n[x](other.md) and [[wiki]]\n```\n\nInline `[y](other.md)` and `[[wiki]]`.\n\n    [z](other.md)\n";
        assert_eq!(links(raw), Vec::new());
    }

    #[test]
    fn a_link_around_an_image_is_still_a_link() {
        let entries = links("[![logo](logo.png)](home.md)");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].raw, "[![logo](logo.png)](home.md)");
    }

    #[test]
    fn a_reference_style_link_resolves_in_the_same_text() {
        let entries = links("See [the guide][g] and [other].\n\n[g]: guide2.md\n[other]: other.md#top\n");
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].target.as_deref(),
            Some("ingest:doc:@repo/github.com/org/web:docs/guide2.md")
        );
        assert_eq!(entries[0].raw, "[the guide][g]");
        assert_eq!(entries[1].fragment.as_deref(), Some("top"));
    }

    #[test]
    fn a_reference_style_link_resolves_from_another_section() {
        let defs = RefDefs::from_sections(["# A\n\nSee [the Guide][G].\n", "# B\n\n[g]: guide2.md\n"]);
        let entries = extract_links(
            "See [the Guide][G].\n",
            Citer::at_path(REPO, "docs/guide.md"),
            &defs,
            Mode::Ingest,
        )
        .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].target.as_deref(),
            Some("ingest:doc:@repo/github.com/org/web:docs/guide2.md")
        );
        // Without the document's definitions the link is only text.
        let alone = extract_links(
            "See [the Guide][G].\n",
            Citer::at_path(REPO, "docs/guide.md"),
            &RefDefs::none(),
            Mode::Ingest,
        )
        .unwrap();
        assert!(alone.is_empty());
    }

    #[test]
    fn wiki_links_keep_the_name_as_written() {
        let entries = links("See [[Setup Guide]], [[notes/api|the API]] and [[intro#Getting Started]].");
        let wiki = |target: &str, raw: &str, fragment: Option<&str>| LinkEntry {
            kind: LinkKind::Link,
            syntax: LinkSyntax::Wiki,
            target: Some(target.to_owned()),
            raw: raw.to_owned(),
            fragment: fragment.map(str::to_owned),
        };
        assert_eq!(
            entries,
            vec![
                wiki("Setup Guide", "[[Setup Guide]]", None),
                wiki("notes/api", "[[notes/api|the API]]", None),
                wiki("intro", "[[intro#Getting Started]]", Some("Getting Started")),
            ]
        );
    }

    #[test]
    fn a_wiki_link_with_no_name_is_dropped() {
        assert_eq!(links("[[#heading]] and [[ ]] and [[|alias]]"), Vec::new());
    }

    #[test]
    fn a_wiki_link_keeps_its_target_with_no_citer_path() {
        let entries = extract_links("[[x]]", Citer::default(), &RefDefs::none(), Mode::Ingest).unwrap();
        assert_eq!(entries[0].target.as_deref(), Some("x"));
    }

    #[test]
    fn a_defined_shortcut_inside_a_wiki_link_does_not_make_a_md_link() {
        let entries = links("See [[x]].\n\n[x]: a.md\n");
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].syntax, LinkSyntax::Wiki);
        assert_eq!(entries[0].raw, "[[x]]");
        // The same shortcut on its own is still a link.
        let alone = links("See [x].\n\n[x]: a.md\n");
        assert_eq!(alone.len(), 1);
        assert_eq!(alone[0].syntax, LinkSyntax::Md);
    }

    #[test]
    fn a_wiki_link_does_not_span_lines_or_html() {
        assert_eq!(links("[[a\nb]]"), Vec::new());
        assert_eq!(links("<!-- [[a]] -->\n"), Vec::new());
    }

    #[test]
    fn slices_take_the_links_that_start_in_them_and_a_fence_is_read_whole() {
        // A fence with a blank line inside, cut between its two halves by the slices.
        let raw = "Lead [one](one.md).\n\n```\n[hidden](h.md)\n\n[also hidden](h2.md)\n```\n\nTail [two](two.md).";
        let cut = raw.find("\n\n[also").unwrap();
        let end_of_fence = raw.find("\n\nTail").unwrap();
        let slices = [0..cut, cut + 2..end_of_fence, end_of_fence + 2..raw.len()];
        let grouped = extract_links_in_slices(
            raw,
            &slices,
            Citer::at_path(REPO, "docs/guide.md"),
            &RefDefs::none(),
            Mode::Ingest,
        )
        .unwrap();
        let raws = |n: usize| grouped[n].iter().map(|e| e.raw.as_str()).collect::<Vec<_>>();
        assert_eq!(raws(0), ["[one](one.md)"]);
        assert!(raws(1).is_empty(), "the second half of the fence is still code");
        assert_eq!(raws(2), ["[two](two.md)"]);
    }

    #[test]
    fn a_link_that_straddles_two_slices_belongs_to_the_one_it_starts_in() {
        let raw = "aaa [one](one.md) bbb";
        let mid = raw.find("one.md").unwrap();
        let grouped = extract_links_in_slices(
            raw,
            &[0..mid, mid..raw.len()],
            Citer::default(),
            &RefDefs::none(),
            Mode::Ingest,
        )
        .unwrap();
        assert_eq!(grouped[0].len(), 1);
        assert!(grouped[1].is_empty());
    }

    #[test]
    fn an_escaped_wiki_link_is_not_a_link() {
        assert_eq!(links(r"\[\[x\]\]"), Vec::new());
    }

    #[test]
    fn a_citation_takes_the_page_key_and_the_anchor() {
        let entries = links("[the setup](elastane:ingest:doc:docs:guide.md:setup/db#deadbeef)");
        assert_eq!(
            entries,
            vec![LinkEntry {
                kind: LinkKind::Cite,
                syntax: LinkSyntax::Md,
                target: Some("ingest:doc:docs:guide.md".to_owned()),
                raw: "[the setup](elastane:ingest:doc:docs:guide.md:setup/db#deadbeef)".to_owned(),
                fragment: Some("setup/db".to_owned()),
            }]
        );
        let wiki = links("[s](elastane:wiki:page:my-page:intro)");
        assert_eq!(wiki[0].target.as_deref(), Some("wiki:page:my-page"));
        assert_eq!(wiki[0].fragment.as_deref(), Some("intro"));
    }

    #[test]
    fn a_malformed_citation_is_kept_with_no_target_on_ingest() {
        let entries = links("[x](elastane:not-an-address)");
        assert_eq!(
            entries,
            vec![LinkEntry {
                kind: LinkKind::Cite,
                syntax: LinkSyntax::Md,
                target: None,
                raw: "[x](elastane:not-an-address)".to_owned(),
                fragment: None,
            }]
        );
    }

    #[test]
    fn a_malformed_citation_is_refused_in_strict_mode() {
        let err = extract_links(
            "fine [a](other.md) then [x](elastane:ingest:doc:docs:guide.md)",
            Citer::default(),
            &RefDefs::none(),
            Mode::Strict,
        )
        .unwrap_err();
        assert_eq!(err.raw, "[x](elastane:ingest:doc:docs:guide.md)");
        // A well-formed citation passes.
        assert!(
            extract_links(
                "[x](elastane:ingest:doc:docs:guide.md:setup)",
                Citer::default(),
                &RefDefs::none(),
                Mode::Strict
            )
            .is_ok()
        );
    }

    #[test]
    fn repeated_links_are_listed_once_in_source_order() {
        let entries = links("[[b]] [x](a.md) [[b]] [x](a.md) [[a]]");
        let raws: Vec<&str> = entries.iter().map(|e| e.raw.as_str()).collect();
        assert_eq!(raws, ["[[b]]", "[x](a.md)", "[[a]]"]);
    }

    #[test]
    fn an_entry_stores_all_five_keys_with_null_for_an_absent_one() {
        let entry = md_link(None, "[x](../../up.md)", None);
        assert_eq!(
            entry.to_json(),
            serde_json::json!({
                "kind": "link",
                "syntax": "md",
                "target": null,
                "raw": "[x](../../up.md)",
                "fragment": null,
            })
        );
    }
}
