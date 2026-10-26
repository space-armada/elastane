//! The Unicode-aware slug recipe of agent-written pages.
//!
//! A page slug and each heading segment of a section anchor are made by [`slug_segment`]. The recipe is NFC
//! normalization, Unicode lowercase, letters and digits kept, and every other run collapsed to one `-`. Leading and
//! trailing `-` are trimmed. A segment never holds `:`, `/` or `#`, since those are not letters or digits.
//!
//! The recipe decides stored IDs, so its character tables must not move with the toolchain. `char::to_lowercase` and
//! `char::is_alphanumeric` follow the Unicode version of the Rust standard library, which changes between releases.
//! This module reads three crates instead: one for NFC, one for lowercase mapping and one for the general category.
//! The NFC crate is a vendored, frozen copy in this workspace. The other two are pinned to an exact version in
//! `Cargo.toml`. [`UNICODE_TABLE_VERSIONS`] reports the Unicode version each one
//! was generated from, and a test pins them. A dependency bump that moves a table fails that test.
//!
//! Letters are the general categories `L*`. Digits are `Nd`, `Nl` and `No`. Combining marks (`Mn`, `Mc`, `Me`) are
//! kept too, since they are part of a word in many scripts: the vowel signs of Devanagari and Thai, Hebrew niqqud and
//! Arabic harakat. A mark belongs to the character before it. A mark that follows a separator, or opens the text,
//! has nothing to belong to and is dropped like a separator.

use elastane_unicode16_nfc::nfc;
use unicode_case_mapping::to_lowercase;
use unicode_general_category::{GeneralCategory, get_general_category};

/// The Unicode version each pinned table was generated from.
pub struct UnicodeTableVersions {
    pub normalization: (u64, u64, u64),
    pub case_mapping: (u64, u64, u64),
    pub general_category: (u64, u64, u64),
}

/// The Unicode versions behind [`slug_segment`].
pub const UNICODE_TABLE_VERSIONS: UnicodeTableVersions = UnicodeTableVersions {
    normalization: (
        elastane_unicode16_nfc::UNICODE_VERSION.0 as u64,
        elastane_unicode16_nfc::UNICODE_VERSION.1 as u64,
        elastane_unicode16_nfc::UNICODE_VERSION.2 as u64,
    ),
    case_mapping: unicode_case_mapping::UNICODE_VERSION,
    general_category: unicode_general_category::UNICODE_VERSION,
};

fn is_letter_or_digit(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
    )
}

/// A combining mark: vowel signs, viramas, niqqud, harakat and the like.
fn is_mark(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::NonspacingMark | GeneralCategory::SpacingMark | GeneralCategory::EnclosingMark
    )
}

/// The lowercase of `c` by the pinned table. A character with no mapping stands for itself.
fn push_lowercase(c: char, out: &mut String) {
    let mapped = to_lowercase(c);
    if mapped == [0; 2] {
        out.push(c);
        return;
    }
    out.extend(
        mapped
            .iter()
            .take_while(|u| **u != 0)
            .filter_map(|u| char::from_u32(*u)),
    );
}

/// The slug of one segment: a page slug or one heading title.
///
/// The result is empty when the text holds no letter or digit. The result is its own fixed point.
pub fn slug_segment(text: &str) -> String {
    let mut lowered = String::with_capacity(text.len());
    for c in nfc(text.chars()) {
        push_lowercase(c, &mut lowered);
    }
    let mut out = String::with_capacity(lowered.len());
    let mut after_separator = true;
    for c in nfc(lowered.chars()) {
        if is_letter_or_digit(c) {
            out.push(c);
            after_separator = false;
        } else if is_mark(c) {
            // A mark belongs to the character it follows. One with nothing to follow starts no segment.
            if !after_separator {
                out.push(c);
            }
        } else if !after_separator {
            out.push('-');
            after_separator = true;
        }
    }
    if out.ends_with('-') {
        out.pop();
    }
    nfc(out.chars()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_table_versions_are_pinned() {
        // A bump of a pinned crate moves these. It re-keys every stored anchor, so it must be a decision.
        assert_eq!(UNICODE_TABLE_VERSIONS.normalization, (16, 0, 0));
        assert_eq!(UNICODE_TABLE_VERSIONS.case_mapping, (16, 0, 0));
        assert_eq!(UNICODE_TABLE_VERSIONS.general_category, (16, 0, 0));
    }

    #[test]
    fn ascii_follows_the_ingest_recipe() {
        assert_eq!(slug_segment("Setup Guide"), "setup-guide");
        assert_eq!(slug_segment("  Hello,   World!  "), "hello-world");
        assert_eq!(slug_segment("a--b__c"), "a-b-c");
        assert_eq!(slug_segment("Step 2: Configure"), "step-2-configure");
    }

    #[test]
    fn separators_the_id_grammar_uses_never_survive() {
        let slug = slug_segment("a:b/c#d");
        assert_eq!(slug, "a-b-c-d");
        for c in [':', '/', '#'] {
            assert!(!slug.contains(c));
        }
    }

    #[test]
    fn symbols_are_separators_so_c_plus_plus_is_c() {
        assert_eq!(slug_segment("C++"), "c");
        assert_eq!(slug_segment("C"), "c");
    }

    #[test]
    fn non_latin_scripts_keep_their_letters() {
        assert_eq!(slug_segment("日本語 の ガイド"), "日本語-の-ガイド");
        assert_eq!(slug_segment("Привет, Мир"), "привет-мир");
        assert_eq!(slug_segment("Ελληνικά"), "ελληνικά");
        assert_eq!(slug_segment("مرحبا بالعالم"), "مرحبا-بالعالم");
    }

    #[test]
    fn combining_marks_stay_with_their_letters() {
        // Devanagari: the vowel sign and the virama are marks.
        assert_eq!(slug_segment("हिन्दी"), "हिन्दी");
        assert_eq!(slug_segment("हिन्दी गाइड"), "हिन्दी-गाइड");
        assert_ne!(slug_segment("की"), slug_segment("कि"));
        assert_ne!(slug_segment("कु"), slug_segment("कू"));
        // Thai.
        assert_eq!(slug_segment("สวัสดี"), "สวัสดี");
        assert_ne!(slug_segment("สวัสดี"), slug_segment("สวสด"));
        // Hebrew niqqud and Arabic harakat.
        assert_eq!(slug_segment("שָׁלוֹם"), "שָׁלוֹם");
        assert_ne!(slug_segment("שָׁלוֹם"), slug_segment("שלום"));
        assert_eq!(slug_segment("مَرْحَبًا"), "مَرْحَبًا");
        assert_ne!(slug_segment("مَرْحَبًا"), slug_segment("مرحبا"));
    }

    #[test]
    fn a_mark_with_no_letter_to_follow_is_dropped() {
        assert_eq!(slug_segment("\u{0301}abc"), "abc");
        assert_eq!(slug_segment("a \u{0301}b"), "a-b");
        assert_eq!(slug_segment("\u{0301}"), "");
        assert_eq!(slug_segment("a\u{0301}\u{0301}"), "\u{00e1}\u{0301}");
    }

    #[test]
    fn unicode_digits_are_kept() {
        assert_eq!(slug_segment("Chapter ٣"), "chapter-٣");
        assert_eq!(slug_segment("Ⅳ and ½"), "ⅳ-and-½");
    }

    #[test]
    fn nfc_makes_composed_and_decomposed_text_one_slug() {
        let composed = "caf\u{00e9}";
        let decomposed = "cafe\u{0301}";
        assert_ne!(composed, decomposed);
        assert_eq!(slug_segment(composed), "caf\u{00e9}");
        assert_eq!(slug_segment(decomposed), slug_segment(composed));
    }

    #[test]
    fn lowercase_uses_the_unicode_mapping() {
        assert_eq!(slug_segment("ÉCOLE"), "école");
        assert_eq!(slug_segment("ΣΊΣΥΦΟΣ"), "σίσυφοσ");
        assert_eq!(slug_segment("Ǆ"), "ǆ");
    }

    #[test]
    fn text_without_letters_or_digits_is_empty() {
        assert_eq!(slug_segment(""), "");
        assert_eq!(slug_segment("!!!"), "");
        assert_eq!(slug_segment("  --  "), "");
        assert_eq!(slug_segment("🦀"), "");
    }

    #[test]
    fn the_result_is_its_own_fixed_point() {
        for text in [
            "Setup Guide",
            "C++",
            "日本語 の ガイド",
            "İstanbul",
            "cafe\u{0301} au lait",
            "한국어",
            "हिन्दी गाइड",
            "สวัสดี",
            "שָׁלוֹם",
            "\u{0301}x \u{0301}y",
            "a:b/c#d",
            "--x--",
        ] {
            let once = slug_segment(text);
            assert_eq!(slug_segment(&once), once, "{text}");
        }
    }
}
