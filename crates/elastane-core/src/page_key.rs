//! Section canonical IDs: the mint and the positional parse, in one module.
//!
//! A document section is stored under `ingest:doc:{seg_a}:{seg_b}:{section_anchor}`, with a `#{hash}` suffix on the
//! anchor when the section split into several sub-chunks. Agent-written pages use `wiki:page:{slug}:{section_anchor}`.
//! The page a section belongs to is the ID minus its anchor.
//!
//! The mint and the parse live together so a change to one cannot drift from the other. Every reader that needs a
//! page key, from GC to the MCP bridge, calls the parse here.
//!
//! The keying segments are colon-free by construction, so the parse is positional. The anchor is everything after the
//! keying segments, and it may hold `:` and `#`. The `#hash` suffix is split off at the right-most `#`, and only when
//! it is exactly eight lowercase hex characters.

use sha2::{Digest, Sha256};

use crate::id_prefix::COMMIT_CANONICAL_ID_PREFIX;
use crate::page_slug::slug_segment;

/// Static prefix shared by every ingested document canonical ID.
pub const DOC_CANONICAL_ID_PREFIX: &str = "ingest:doc:";

/// The start of the first segment of a repo-scoped doc ID, such as `@repo/github.com/org/web`.
pub const DOC_REPO_MARKER: &str = "@repo/";

/// The start of the first segment of a corpus-scoped doc ID, such as `@corpus/wiki`.
pub const DOC_CORPUS_MARKER: &str = "@corpus/";

/// Whether a doc ID's first segment names a repo or a corpus, and so is unique across source systems.
///
/// A legacy first segment is a directory basename, which two unrelated sources can share.
pub fn is_scoped_first_segment(first_segment: &str) -> bool {
    first_segment.starts_with(DOC_REPO_MARKER) || first_segment.starts_with(DOC_CORPUS_MARKER)
}

/// Static prefix shared by every agent-written page section ID.
pub const WIKI_PAGE_ID_PREFIX: &str = "wiki:page:";

/// Sentinel section anchor used for content appearing before the first heading.
///
/// The leading underscore cannot collide with any heading-derived slug, whose alphabet is `[a-z0-9/-]`.
pub const ROOT_SECTION_ANCHOR: &str = "_root";

/// Number of hex characters from the sub-chunk content's sha256 digest used as the disambiguator suffix when a section
/// is split into two or more sub-chunks.
pub const SUB_CHUNK_HASH_LEN: usize = 8;

/// Maximum byte length of an assembled document canonical ID.
pub const DOC_CANONICAL_ID_BYTE_CAP: usize = 2048;

/// Maximum byte length of an agent-written page slug.
pub const WIKI_SLUG_BYTE_CAP: usize = 256;

/// A canonical ID that cannot be minted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
pub struct PageKeyError {
    reason: String,
}

impl PageKeyError {
    fn new(reason: String) -> Self {
        Self { reason }
    }

    /// The human-readable reason, without any wrapper.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

/// First `SUB_CHUNK_HASH_LEN` hex characters of `sha256(text)`.
pub fn sub_chunk_hash(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    digest[..SUB_CHUNK_HASH_LEN].to_string()
}

/// The sub-chunk hash of the `occurrence`-th copy of identical text within one section.
///
/// The first copy (`occurrence` 0) keeps [`sub_chunk_hash`]. A later copy adds its ordinal to the hash input, so
/// identical sub-chunks mint distinct IDs and the first copy's ID does not move when a twin appears or goes.
pub fn salted_sub_chunk_hash(text: &str, occurrence: usize) -> String {
    if occurrence == 0 {
        return sub_chunk_hash(text);
    }
    sub_chunk_hash(&format!("{text}\u{0}{occurrence}"))
}

/// Checks that `slug` can key an agent-written page, and returns the page key `wiki:page:{slug}`.
///
/// The slug must be non-empty, within [`WIKI_SLUG_BYTE_CAP`] bytes, and equal to its own normalization. A slug that
/// normalizes to something else is refused and not rewritten, so `C++` cannot stand for the page `c`. Every error
/// names the page key as given.
pub fn mint_wiki_page_key(slug: &str) -> Result<String, PageKeyError> {
    let key = format!("{WIKI_PAGE_ID_PREFIX}{slug}");
    if slug.is_empty() {
        return Err(PageKeyError::new(format!(
            "page key `{key}` has no slug: a page needs a non-empty slug"
        )));
    }
    if slug.len() > WIKI_SLUG_BYTE_CAP {
        return Err(PageKeyError::new(format!(
            "page key `{key}` has a {}-byte slug, over the {WIKI_SLUG_BYTE_CAP}-byte cap",
            slug.len()
        )));
    }
    let normalized = slug_segment(slug);
    if normalized.is_empty() {
        return Err(PageKeyError::new(format!(
            "page key `{key}` has a slug with no letters or digits"
        )));
    }
    if normalized != slug {
        return Err(PageKeyError::new(format!(
            "page key `{key}` is not normalized: the slug must already be `{normalized}`. \
            A slug is lowercase letters and digits in any script, joined by single `-`. Pass the normalized slug"
        )));
    }
    Ok(key)
}

/// The section anchor of a heading path: each heading's [`slug_segment`], joined by `/`.
///
/// An empty path is content before the first heading, and takes [`ROOT_SECTION_ANCHOR`]. A heading with no letters or
/// digits slugs to nothing and is refused, naming that heading. The result never holds `:` or `#`.
pub fn wiki_section_anchor(heading_path: &[String]) -> Result<String, PageKeyError> {
    if heading_path.is_empty() {
        return Ok(ROOT_SECTION_ANCHOR.to_owned());
    }
    let mut segments = Vec::with_capacity(heading_path.len());
    for heading in heading_path {
        let segment = slug_segment(heading);
        if segment.is_empty() {
            return Err(PageKeyError::new(format!(
                "heading {heading:?} has no letters or digits, so it makes no section anchor. \
                Give the heading a word or a number"
            )));
        }
        segments.push(segment);
    }
    Ok(segments.join("/"))
}

/// Assemble and validate a section ID of the shape `wiki:page:{slug}:{section_anchor}`, with a `#hash` suffix when the
/// parent section was split into two or more sub-chunks.
///
/// `occurrence` is the 0-based count of earlier sub-chunks with identical text in the same section. It salts the
/// suffix per [`salted_sub_chunk_hash`]. The slug must pass [`mint_wiki_page_key`], the anchor must have no empty
/// segment, and the whole ID must fit [`DOC_CANONICAL_ID_BYTE_CAP`] bytes.
pub fn assemble_wiki_section_id(
    slug: &str,
    section_anchor: &str,
    sub_chunk_total: usize,
    content: &str,
    occurrence: usize,
) -> Result<String, PageKeyError> {
    let key = mint_wiki_page_key(slug)?;
    if section_anchor != ROOT_SECTION_ANCHOR && section_anchor.split('/').any(|seg| seg.is_empty()) {
        return Err(PageKeyError::new(format!(
            "section anchor {section_anchor:?} of `{key}` has an empty segment"
        )));
    }
    if section_anchor.contains([':', '#']) {
        return Err(PageKeyError::new(format!(
            "section anchor {section_anchor:?} of `{key}` holds a `:` or `#`, which the ID grammar reserves"
        )));
    }
    let mut id = format!("{key}:{section_anchor}");
    if sub_chunk_total >= 2 {
        id.push('#');
        id.push_str(&salted_sub_chunk_hash(content, occurrence));
    }
    if id.len() > DOC_CANONICAL_ID_BYTE_CAP {
        return Err(PageKeyError::new(format!(
            "section ID of `{key}` is {} bytes, exceeds the {DOC_CANONICAL_ID_BYTE_CAP}-byte cap. \
            Shorten the section's heading path",
            id.len()
        )));
    }
    Ok(id)
}

/// Assemble and validate a document canonical ID of the shape `ingest:doc:{seg_a}:{seg_b}:{section_anchor}`, with a
/// `#hash` suffix when the parent section was split into two or more sub-chunks.
///
/// This is the single choke point both document ID forms route through: the path form (`source_dir` plus
/// `relative_path`) and the external page-ID form (`source_system` plus `source_page_id`). `seg_a_label` and
/// `seg_b_label` name the two keying fields, so overflow diagnostics report each caller's own coordinate names.
///
/// An anchor that contains empty `/`-separated segments (a non-ASCII or all-punctuation heading slugged to `""`) is
/// rejected loudly here rather than risking collisions. The total byte length is capped.
///
/// A source-provided anchor that itself ends in `#` plus eight lowercase hex characters reads back as a sub-chunk
/// suffix. The parse cannot tell the two apart.
pub fn assemble_doc_canonical_id(
    seg_a: &str,
    seg_a_label: &str,
    seg_b: &str,
    seg_b_label: &str,
    section_anchor: &str,
    sub_chunk_total: usize,
    content: &str,
) -> Result<String, PageKeyError> {
    if section_anchor != ROOT_SECTION_ANCHOR && section_anchor.split('/').any(|seg| seg.is_empty()) {
        return Err(PageKeyError::new(format!(
            "section anchor {section_anchor:?} contains empty segment(s) \
            (a heading or section component slugged to the empty string — non-ASCII or \
            punctuation-only). Rename the offending heading so it contains ASCII alphanumerics"
        )));
    }

    // `:` is the canonical-ID segment separator, and the namespace parse recovers `(seg_a, seg_b)` positionally by
    // splitting on it. A colon in either keying field would mis-split that parse and collapse distinct namespaces.
    // The section anchor, the trailing segment, may contain colons. It does not affect grouping.
    let mut colon_offenders: Vec<&str> = Vec::new();
    if seg_a.contains(':') {
        colon_offenders.push(seg_a_label);
    }
    if seg_b.contains(':') {
        colon_offenders.push(seg_b_label);
    }
    if !colon_offenders.is_empty() {
        return Err(PageKeyError::new(format!(
            "keying field(s) {} contain a `:`, which is the canonical-ID segment \
            separator; they must be colon-free so orphan-GC namespace grouping stays sound",
            colon_offenders.join(" and ")
        )));
    }

    let mut id = format!("{DOC_CANONICAL_ID_PREFIX}{seg_a}:{seg_b}:{section_anchor}");
    if sub_chunk_total >= 2 {
        let hash = sub_chunk_hash(content);
        id.push('#');
        id.push_str(&hash);
    }

    if id.len() <= DOC_CANONICAL_ID_BYTE_CAP {
        return Ok(id);
    }

    let mut offenders: Vec<String> = Vec::new();
    if seg_a.len() > 1024 {
        offenders.push(format!("{seg_a_label} is {} bytes", seg_a.len()));
    }
    if seg_b.len() > 1024 {
        offenders.push(format!("{seg_b_label} is {} bytes", seg_b.len()));
    }
    if section_anchor.len() > 1024 {
        offenders.push(format!("section_anchor is {} bytes", section_anchor.len()));
    }
    if offenders.is_empty() {
        offenders.push(format!(
            "combined {seg_a_label} ({} bytes) + {seg_b_label} ({} bytes) + section_anchor ({} bytes){} exceed budget",
            seg_a.len(),
            seg_b.len(),
            section_anchor.len(),
            if sub_chunk_total >= 2 {
                format!(" + sub-chunk hash ({} bytes)", SUB_CHUNK_HASH_LEN + 1)
            } else {
                String::new()
            },
        ));
    }
    Err(PageKeyError::new(format!(
        "canonical ID is {} bytes, exceeds {}-byte cap: {}",
        id.len(),
        DOC_CANONICAL_ID_BYTE_CAP,
        offenders.join("; ")
    )))
}

/// Maximum byte length of an assembled commit canonical ID.
pub const COMMIT_CANONICAL_ID_BYTE_CAP: usize = 2048;

/// Maximum byte length of a repo identity, the part of a commit ID that names the repository.
pub const REPO_NAME_BYTE_CAP: usize = 256;

/// Mint `ingest:commit:{repo_identity}:{commit_sha}` and check the total byte length against
/// [`COMMIT_CANONICAL_ID_BYTE_CAP`].
///
/// This is the one commit-ID mint. Commit ingest builds an ID with it, and the layer stack re-mints with it to check
/// that a commit's `repository` and `commit_sha` rebuild the ID the commit is stored under. On over-cap, the error
/// names the component or components responsible, with their byte counts.
pub fn mint_commit_canonical_id(repo_identity: &str, commit_sha: &str) -> Result<String, PageKeyError> {
    let id = format!("{COMMIT_CANONICAL_ID_PREFIX}{repo_identity}:{commit_sha}");
    if id.len() <= COMMIT_CANONICAL_ID_BYTE_CAP {
        return Ok(id);
    }

    // Fixed overhead: the prefix and the `:` between the repo identity and the SHA.
    let fixed = COMMIT_CANONICAL_ID_PREFIX.len() + 1;
    let budget = COMMIT_CANONICAL_ID_BYTE_CAP.saturating_sub(fixed);
    let mut offenders: Vec<String> = Vec::new();
    if repo_identity.len() > REPO_NAME_BYTE_CAP {
        offenders.push(format!("repo_identity is {} bytes", repo_identity.len()));
    }
    if commit_sha.len() > 64 {
        offenders.push(format!("commit_sha is {} bytes", commit_sha.len()));
    }
    if offenders.is_empty() {
        offenders.push(format!(
            "combined repo_identity ({} bytes) + commit_sha ({} bytes) exceed budget of {} bytes",
            repo_identity.len(),
            commit_sha.len(),
            budget
        ));
    }
    Err(PageKeyError::new(format!(
        "canonical ID is {} bytes, exceeds {}-byte cap: {}",
        id.len(),
        COMMIT_CANONICAL_ID_BYTE_CAP,
        offenders.join("; ")
    )))
}

/// Mint the page key of an `ingest:doc:` page: `ingest:doc:{seg_a}:{seg_b}`.
///
/// This is the key [`parse_section_id`] reads back from a section ID, with no anchor. Both keying segments pass the
/// checks [`assemble_doc_canonical_id`] makes: neither is empty, neither holds a `:`, and the key fits the ID byte cap
/// with room for an anchor. A link target and a `path_alias` take this key, so a link names a page the same way a
/// section ID does.
pub fn mint_doc_page_key(seg_a: &str, seg_b: &str) -> Result<String, PageKeyError> {
    if seg_a.is_empty() || seg_b.is_empty() {
        return Err(PageKeyError::new(
            "a page key needs two non-empty keying segments".to_owned(),
        ));
    }
    if seg_a.contains(':') || seg_b.contains(':') {
        return Err(PageKeyError::new(
            "a page key's keying segments must be colon-free".to_owned(),
        ));
    }
    let key = format!("{DOC_CANONICAL_ID_PREFIX}{seg_a}:{seg_b}");
    // A section ID adds `:{anchor}` and a sub-chunk suffix to the key, so a key over half the cap cannot name a section.
    if key.len() > DOC_CANONICAL_ID_BYTE_CAP / 2 {
        return Err(PageKeyError::new(format!(
            "a page key is {} bytes, over the {}-byte cap",
            key.len(),
            DOC_CANONICAL_ID_BYTE_CAP / 2
        )));
    }
    Ok(key)
}

/// Resolve a relative link destination against the citing file, lexically and with no filesystem access.
///
/// `citing_file` and the result are paths relative to the corpus root. `./`, `../` and a leading `/` (corpus-root
/// relative) are handled. Returns `None` when the path escapes above the root or collapses to empty.
pub fn normalize_relative_path(citing_file: &str, dest: &str) -> Option<String> {
    let mut stack: Vec<&str> = Vec::new();
    if !dest.starts_with('/') {
        // Seed with the citing file's directory components.
        let dir = match citing_file.rsplit_once('/') {
            Some((dir, _)) => dir,
            None => "",
        };
        for seg in dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg);
            }
        }
    }
    for seg in dest.trim_start_matches('/').split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                // Popping past the root means the link escaped the corpus.
                stack.pop()?;
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return None;
    }
    Some(stack.join("/"))
}

/// Which namespace a page-forming section ID belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageNamespace {
    /// `ingest:doc:` sections, keyed by two segments.
    IngestDoc,
    /// `wiki:page:` sections, keyed by the slug.
    WikiPage,
}

/// A section canonical ID split into its page key, anchor and sub-chunk suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionId<'a> {
    pub namespace: PageNamespace,
    /// The ID minus its anchor: the prefix plus the keying segments.
    pub page_key: &'a str,
    /// First keying segment: `source_dir` or `source_system` for `ingest:doc:`, the slug for `wiki:page:`.
    pub first_segment: &'a str,
    /// Second keying segment: `relative_path` or `source_page_id`. Always `None` for `wiki:page:`.
    pub second_segment: Option<&'a str>,
    /// The section anchor, without any sub-chunk suffix. Never empty.
    pub anchor: &'a str,
    /// The sub-chunk hash, without its `#`, when the section split.
    pub sub_chunk_hash: Option<&'a str>,
    /// Everything after the keying segments, suffix included.
    pub anchor_with_suffix: &'a str,
}

/// Parse a section canonical ID. Returns `None` for any ID that forms no page.
///
/// Only `ingest:doc:` and `wiki:page:` IDs form pages. `ingest:commit:` and every other namespace return `None`, as
/// does an ID with an empty keying segment or an empty anchor.
pub fn parse_section_id(canonical_id: &str) -> Option<SectionId<'_>> {
    if let Some(rest) = canonical_id.strip_prefix(DOC_CANONICAL_ID_PREFIX) {
        let mut parts = rest.splitn(3, ':');
        let first = parts.next()?;
        let second = parts.next()?;
        let tail = parts.next()?;
        if first.is_empty() || second.is_empty() {
            return None;
        }
        let key_len = DOC_CANONICAL_ID_PREFIX.len() + first.len() + 1 + second.len();
        let (anchor, hash) = split_sub_chunk_suffix(tail);
        if anchor.is_empty() {
            return None;
        }
        return Some(SectionId {
            namespace: PageNamespace::IngestDoc,
            page_key: &canonical_id[..key_len],
            first_segment: first,
            second_segment: Some(second),
            anchor,
            sub_chunk_hash: hash,
            anchor_with_suffix: tail,
        });
    }
    if let Some(rest) = canonical_id.strip_prefix(WIKI_PAGE_ID_PREFIX) {
        let (slug, tail) = rest.split_once(':')?;
        if slug.is_empty() {
            return None;
        }
        let key_len = WIKI_PAGE_ID_PREFIX.len() + slug.len();
        let (anchor, hash) = split_sub_chunk_suffix(tail);
        if anchor.is_empty() {
            return None;
        }
        return Some(SectionId {
            namespace: PageNamespace::WikiPage,
            page_key: &canonical_id[..key_len],
            first_segment: slug,
            second_segment: None,
            anchor,
            sub_chunk_hash: hash,
            anchor_with_suffix: tail,
        });
    }
    None
}

/// The page key of a section ID, or `None` when the ID forms no page.
pub fn page_key_of(canonical_id: &str) -> Option<&str> {
    parse_section_id(canonical_id).map(|id| id.page_key)
}

/// An anchor without its sub-chunk suffix, by the rule the parse uses. An anchor with no suffix comes back whole.
pub fn strip_sub_chunk_suffix(anchor: &str) -> &str {
    split_sub_chunk_suffix(anchor).0
}

/// Split a trailing `#{hash}` off an anchor. The cut is at the right-most `#`, and only when what follows is exactly
/// `SUB_CHUNK_HASH_LEN` lowercase hex characters. Paths and native anchors may hold `#`, so any other `#` stays.
fn split_sub_chunk_suffix(tail: &str) -> (&str, Option<&str>) {
    if let Some(pos) = tail.rfind('#') {
        let hash = &tail[pos + 1..];
        if hash.len() == SUB_CHUNK_HASH_LEN && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return (&tail[..pos], Some(hash));
        }
    }
    (tail, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mint(a: &str, b: &str, anchor: &str, total: usize, content: &str) -> String {
        assemble_doc_canonical_id(a, "source_dir", b, "relative_path", anchor, total, content).unwrap()
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn a_commit_id_is_the_prefix_the_identity_and_the_sha() {
        assert_eq!(
            mint_commit_canonical_id("github.com/foo/bar", SHA).unwrap(),
            format!("ingest:commit:github.com/foo/bar:{SHA}")
        );
    }

    #[test]
    fn a_commit_id_at_the_cap_mints_and_one_byte_over_does_not() {
        let fixed = COMMIT_CANONICAL_ID_PREFIX.len() + 1 + SHA.len();
        let at_cap = "x".repeat(COMMIT_CANONICAL_ID_BYTE_CAP - fixed);
        assert_eq!(
            mint_commit_canonical_id(&at_cap, SHA).unwrap().len(),
            COMMIT_CANONICAL_ID_BYTE_CAP
        );

        let over = "x".repeat(COMMIT_CANONICAL_ID_BYTE_CAP - fixed + 1);
        let error = mint_commit_canonical_id(&over, SHA).unwrap_err();
        assert!(error.reason().contains("2048"), "{}", error.reason());
    }

    #[test]
    fn an_over_cap_commit_id_names_the_component_that_caused_it() {
        let long_identity = "x".repeat(COMMIT_CANONICAL_ID_BYTE_CAP);
        let error = mint_commit_canonical_id(&long_identity, SHA).unwrap_err();
        assert!(error.reason().contains("repo_identity is"), "{}", error.reason());

        let long_sha = "a".repeat(COMMIT_CANONICAL_ID_BYTE_CAP);
        let error = mint_commit_canonical_id("github.com/foo/bar", &long_sha).unwrap_err();
        assert!(error.reason().contains("commit_sha is"), "{}", error.reason());
    }

    #[test]
    fn round_trips_plain_ids() {
        let id = mint("docs", "guide.md", "setup/db", 1, "x");
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.namespace, PageNamespace::IngestDoc);
        assert_eq!(parsed.page_key, "ingest:doc:docs:guide.md");
        assert_eq!(parsed.first_segment, "docs");
        assert_eq!(parsed.second_segment, Some("guide.md"));
        assert_eq!(parsed.anchor, "setup/db");
        assert_eq!(parsed.sub_chunk_hash, None);
        assert_eq!(parsed.anchor_with_suffix, "setup/db");
    }

    #[test]
    fn a_minted_page_key_is_what_the_parse_reads_back() {
        let key = mint_doc_page_key("@repo/github.com/org/web", "docs/guide.md").unwrap();
        assert_eq!(key, "ingest:doc:@repo/github.com/org/web:docs/guide.md");
        let id = format!("{key}:setup");
        assert_eq!(page_key_of(&id), Some(key.as_str()));
    }

    #[test]
    fn a_page_key_needs_clean_keying_segments() {
        assert!(mint_doc_page_key("", "a.md").is_err());
        assert!(mint_doc_page_key("docs", "").is_err());
        assert!(mint_doc_page_key("do:cs", "a.md").is_err());
        assert!(mint_doc_page_key("docs", "a:b.md").is_err());
        assert!(mint_doc_page_key("docs", &"x".repeat(DOC_CANONICAL_ID_BYTE_CAP)).is_err());
    }

    #[test]
    fn normalize_relative_path_resolves_relative_and_root_paths() {
        assert_eq!(
            normalize_relative_path("guide.md", "other.md").as_deref(),
            Some("other.md")
        );
        assert_eq!(
            normalize_relative_path("sub/guide.md", "other.md").as_deref(),
            Some("sub/other.md")
        );
        assert_eq!(
            normalize_relative_path("sub/guide.md", "./x.md").as_deref(),
            Some("sub/x.md")
        );
        assert_eq!(
            normalize_relative_path("sub/guide.md", "../other.md").as_deref(),
            Some("other.md")
        );
        assert_eq!(
            normalize_relative_path("a/b/guide.md", "../../x.md").as_deref(),
            Some("x.md")
        );
        // A leading slash is corpus-root-relative.
        assert_eq!(
            normalize_relative_path("sub/guide.md", "/abs.md").as_deref(),
            Some("abs.md")
        );
    }

    #[test]
    fn normalize_relative_path_rejects_an_escape_above_the_root() {
        assert_eq!(normalize_relative_path("guide.md", "../escape.md"), None);
        assert_eq!(normalize_relative_path("a/guide.md", "../../too-far.md"), None);
        assert_eq!(normalize_relative_path("guide.md", ""), None);
    }

    #[test]
    fn round_trips_split_sections() {
        let id = mint("docs", "guide.md", "big", 3, "some text");
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.page_key, "ingest:doc:docs:guide.md");
        assert_eq!(parsed.anchor, "big");
        let hash = sub_chunk_hash("some text");
        assert_eq!(parsed.sub_chunk_hash, Some(hash.as_str()));
        assert_eq!(parsed.anchor_with_suffix, format!("big#{hash}"));
    }

    #[test]
    fn round_trips_anchors_containing_colons() {
        let id = mint("docs", "guide.md", "block:abc:def", 2, "t");
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.page_key, "ingest:doc:docs:guide.md");
        assert_eq!(parsed.anchor, "block:abc:def");
        assert!(parsed.sub_chunk_hash.is_some());
    }

    #[test]
    fn round_trips_paths_containing_hashes() {
        let id = mint("docs", "notes#1/a#b.md", "intro", 2, "t");
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.second_segment, Some("notes#1/a#b.md"));
        assert_eq!(parsed.page_key, "ingest:doc:docs:notes#1/a#b.md");
        assert_eq!(parsed.anchor, "intro");
        assert!(parsed.sub_chunk_hash.is_some());
    }

    #[test]
    fn round_trips_repo_and_corpus_first_segments() {
        let repo = mint("@repo/github.com/org/web", "docs/guide.md", "setup", 1, "t");
        let parsed = parse_section_id(&repo).unwrap();
        assert_eq!(parsed.page_key, "ingest:doc:@repo/github.com/org/web:docs/guide.md");
        assert_eq!(parsed.first_segment, "@repo/github.com/org/web");
        let corpus = mint("@corpus/wiki", "a.md", "intro", 2, "t");
        let parsed = parse_section_id(&corpus).unwrap();
        assert_eq!(parsed.page_key, "ingest:doc:@corpus/wiki:a.md");
        assert_eq!(parsed.first_segment, "@corpus/wiki");
    }

    #[test]
    fn round_trips_the_root_anchor() {
        let id = mint("docs", "guide.md", ROOT_SECTION_ANCHOR, 2, "t");
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.anchor, ROOT_SECTION_ANCHOR);
        assert!(parsed.sub_chunk_hash.is_some());
    }

    #[test]
    fn page_id_form_round_trips() {
        let id = assemble_doc_canonical_id(
            "confluence",
            "source_system",
            "12345",
            "source_page_id",
            "setup",
            1,
            "t",
        )
        .unwrap();
        assert_eq!(page_key_of(&id), Some("ingest:doc:confluence:12345"));
    }

    #[test]
    fn only_eight_lowercase_hex_characters_are_a_suffix() {
        for tail in ["a#ABCDEF12", "a#abcdef1", "a#abcdef123", "a#abcdefgh", "a#"] {
            let id = format!("ingest:doc:docs:g.md:{tail}");
            let parsed = parse_section_id(&id).unwrap();
            assert_eq!(parsed.sub_chunk_hash, None, "{tail}");
            assert_eq!(parsed.anchor, tail, "{tail}");
        }
    }

    #[test]
    fn strip_sub_chunk_suffix_keeps_a_native_hash() {
        assert_eq!(strip_sub_chunk_suffix("setup#abcd1234"), "setup");
        assert_eq!(strip_sub_chunk_suffix("a#b/c"), "a#b/c");
        assert_eq!(strip_sub_chunk_suffix("a#b#abcd1234"), "a#b");
        assert_eq!(strip_sub_chunk_suffix("#abcd1234"), "");
    }

    #[test]
    fn suffix_splits_at_the_rightmost_hash() {
        let parsed = parse_section_id("ingest:doc:docs:g.md:a#b#deadbeef").unwrap();
        assert_eq!(parsed.anchor, "a#b");
        assert_eq!(parsed.sub_chunk_hash, Some("deadbeef"));
    }

    #[test]
    fn empty_anchor_forms_no_page() {
        assert_eq!(parse_section_id("ingest:doc:docs:g.md:"), None);
        assert_eq!(parse_section_id("ingest:doc:docs:g.md"), None);
        assert_eq!(parse_section_id("ingest:doc:docs:g.md:#deadbeef"), None);
        assert_eq!(parse_section_id("wiki:page:slug:"), None);
    }

    #[test]
    fn empty_keying_segment_forms_no_page() {
        assert_eq!(parse_section_id("ingest:doc::g.md:a"), None);
        assert_eq!(parse_section_id("ingest:doc:docs::a"), None);
        assert_eq!(parse_section_id("wiki:page::a"), None);
    }

    #[test]
    fn wiki_page_keys_are_prefix_plus_slug() {
        let parsed = parse_section_id("wiki:page:my-page:sec:one#deadbeef").unwrap();
        assert_eq!(parsed.namespace, PageNamespace::WikiPage);
        assert_eq!(parsed.page_key, "wiki:page:my-page");
        assert_eq!(parsed.second_segment, None);
        assert_eq!(parsed.anchor, "sec:one");
        assert_eq!(parsed.sub_chunk_hash, Some("deadbeef"));
    }

    #[test]
    fn other_namespaces_form_no_page() {
        for id in [
            "ingest:commit:repo:abc123",
            "ingest:commit:docs:g.md:a",
            "fact:docs:g.md:a",
            "page:x:y",
            "5f0e0f6c-0000-0000-0000-000000000000",
            "",
            "garbage",
            "ingest:doc:",
        ] {
            assert_eq!(parse_section_id(id), None, "{id:?}");
            assert_eq!(page_key_of(id), None, "{id:?}");
        }
    }

    fn wiki(slug: &str, anchor: &str, total: usize, content: &str, occurrence: usize) -> String {
        assemble_wiki_section_id(slug, anchor, total, content, occurrence).unwrap()
    }

    fn headings(titles: &[&str]) -> Vec<String> {
        titles.iter().map(|t| (*t).to_owned()).collect()
    }

    #[test]
    fn no_ingest_doc_id_changes() {
        // sha256("abc") starts with ba7816bf. The occurrence salt is for `wiki:page:` only.
        assert_eq!(
            mint("docs", "guide.md", "big", 3, "abc"),
            "ingest:doc:docs:guide.md:big#ba7816bf"
        );
        assert_eq!(
            mint("docs", "guide.md", "big", 1, "abc"),
            "ingest:doc:docs:guide.md:big"
        );
        assert_eq!(sub_chunk_hash("abc"), "ba7816bf");
        assert_eq!(salted_sub_chunk_hash("abc", 0), "ba7816bf");
    }

    #[test]
    fn wiki_section_ids_round_trip_through_the_parse() {
        let id = wiki("my-page", "setup/db", 1, "x", 0);
        assert_eq!(id, "wiki:page:my-page:setup/db");
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.namespace, PageNamespace::WikiPage);
        assert_eq!(parsed.page_key, "wiki:page:my-page");
        assert_eq!(parsed.first_segment, "my-page");
        assert_eq!(parsed.anchor, "setup/db");
        assert_eq!(parsed.sub_chunk_hash, None);
        assert_eq!(page_key_of(&id), Some(mint_wiki_page_key("my-page").unwrap().as_str()));

        let split = wiki("my-page", "setup/db", 2, "some text", 0);
        let parsed = parse_section_id(&split).unwrap();
        assert_eq!(parsed.anchor, "setup/db");
        assert_eq!(parsed.sub_chunk_hash, Some(sub_chunk_hash("some text").as_str()));

        let root = wiki("my-page", ROOT_SECTION_ANCHOR, 1, "x", 0);
        assert_eq!(parse_section_id(&root).unwrap().anchor, ROOT_SECTION_ANCHOR);
    }

    #[test]
    fn wiki_section_ids_round_trip_in_any_script() {
        let slug = slug_segment("日本語 ガイド");
        let anchor = wiki_section_anchor(&headings(&["Привет Мир", "Ελληνικά"])).unwrap();
        assert_eq!(anchor, "привет-мир/ελληνικά");
        let id = wiki(&slug, &anchor, 2, "text", 0);
        let parsed = parse_section_id(&id).unwrap();
        assert_eq!(parsed.first_segment, slug);
        assert_eq!(parsed.anchor, anchor);
        assert!(parsed.sub_chunk_hash.is_some());
    }

    #[test]
    fn a_slug_must_already_be_normalized() {
        assert_eq!(mint_wiki_page_key("c").unwrap(), "wiki:page:c");
        assert_eq!(mint_wiki_page_key("日本語-ガイド").unwrap(), "wiki:page:日本語-ガイド");
        assert_eq!(mint_wiki_page_key("हिन्दी").unwrap(), "wiki:page:हिन्दी");
        assert_eq!(mint_wiki_page_key("สวัสดี").unwrap(), "wiki:page:สวัสดี");
        for bad in [
            "C++",
            "My Page",
            "a:b",
            "a/b",
            "a#b",
            "-a",
            "a-",
            "a--b",
            "Café",
            "cafe\u{0301}",
        ] {
            let error = mint_wiki_page_key(bad).unwrap_err();
            assert!(
                error.reason().contains(&format!("wiki:page:{bad}")),
                "{bad}: {}",
                error.reason()
            );
        }
    }

    #[test]
    fn a_missing_or_over_long_or_symbol_only_slug_is_refused() {
        let empty = mint_wiki_page_key("").unwrap_err();
        assert!(empty.reason().contains("wiki:page:"), "{}", empty.reason());
        let long = "a".repeat(WIKI_SLUG_BYTE_CAP + 1);
        let over = mint_wiki_page_key(&long).unwrap_err();
        assert!(over.reason().contains("cap"), "{}", over.reason());
        mint_wiki_page_key(&"a".repeat(WIKI_SLUG_BYTE_CAP)).unwrap();
        let symbols = mint_wiki_page_key("---").unwrap_err();
        assert!(
            symbols.reason().contains("no letters or digits"),
            "{}",
            symbols.reason()
        );
    }

    #[test]
    fn anchors_join_heading_segments_and_name_an_empty_one() {
        assert_eq!(wiki_section_anchor(&[]).unwrap(), ROOT_SECTION_ANCHOR);
        assert_eq!(
            wiki_section_anchor(&headings(&["Setup Guide", "Step 2: DB"])).unwrap(),
            "setup-guide/step-2-db"
        );
        let error = wiki_section_anchor(&headings(&["Setup", "!!!"])).unwrap_err();
        assert!(error.reason().contains("\"!!!\""), "{}", error.reason());
        // `C++` is a heading with a letter, so it is not empty. It slugs to `c`.
        assert_eq!(wiki_section_anchor(&headings(&["C++"])).unwrap(), "c");
    }

    #[test]
    fn identical_sub_chunks_get_distinct_ids_and_the_first_keeps_the_plain_hash() {
        let first = wiki("p", "a", 3, "same text", 0);
        let second = wiki("p", "a", 3, "same text", 1);
        let third = wiki("p", "a", 3, "same text", 2);
        assert_eq!(first, format!("wiki:page:p:a#{}", sub_chunk_hash("same text")));
        assert_ne!(first, second);
        assert_ne!(second, third);
        assert_ne!(first, third);
        // The suffix is still a sub-chunk suffix, so the parse strips it.
        for id in [&first, &second, &third] {
            assert_eq!(parse_section_id(id).unwrap().anchor, "a");
            assert!(parse_section_id(id).unwrap().sub_chunk_hash.is_some());
        }
    }

    #[test]
    fn the_salt_is_deterministic_and_keeps_the_first_copy_stable() {
        assert_eq!(salted_sub_chunk_hash("t", 1), salted_sub_chunk_hash("t", 1));
        assert_ne!(salted_sub_chunk_hash("t", 1), salted_sub_chunk_hash("t", 2));
        assert_ne!(salted_sub_chunk_hash("t", 1), salted_sub_chunk_hash("t", 0));
        // A twin appearing or going does not move the first copy.
        assert_eq!(wiki("p", "a", 2, "t", 0), wiki("p", "a", 5, "t", 0));
    }

    #[test]
    fn a_wiki_section_id_keeps_its_checks() {
        assert!(assemble_wiki_section_id("C++", "a", 1, "t", 0).is_err());
        assert!(assemble_wiki_section_id("p", "a//b", 1, "t", 0).is_err());
        assert!(assemble_wiki_section_id("p", "a:b", 1, "t", 0).is_err());
        assert!(assemble_wiki_section_id("p", "a#b", 1, "t", 0).is_err());
        let long_anchor = "x".repeat(DOC_CANONICAL_ID_BYTE_CAP);
        let over = assemble_wiki_section_id("p", &long_anchor, 1, "t", 0).unwrap_err();
        assert!(over.reason().contains("exceeds"), "{}", over.reason());
    }

    #[test]
    fn mint_keeps_its_checks() {
        let colon = assemble_doc_canonical_id("a:b", "source_dir", "g.md", "relative_path", "_root", 1, "t");
        assert!(colon.unwrap_err().reason().contains("source_dir"));
        let empty_seg = assemble_doc_canonical_id("a", "source_dir", "g.md", "relative_path", "a//b", 1, "t");
        assert!(empty_seg.unwrap_err().reason().contains("empty segment"));
        let long = "x".repeat(DOC_CANONICAL_ID_BYTE_CAP);
        let over = assemble_doc_canonical_id("a", "source_dir", &long, "relative_path", "s", 1, "t");
        assert!(over.unwrap_err().reason().contains("exceeds"));
    }
}
