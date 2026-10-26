// Copyright 2012-2015 The Rust Project Developers. See the COPYRIGHT
// file at the top-level directory of this distribution and at
// http://rust-lang.org/COPYRIGHT.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! Unicode 16 NFC, frozen.
//!
//! This is the canonical-composition path of `unicode-normalization` 0.1.24, vendored with its Unicode 16 tables.
//! Nothing here follows a dependency bump. A caller that stores IDs built from NFC output uses this crate so that
//! the output does not move when another crate in the build pulls a newer `unicode-normalization`.
//!
//! The decomposition, recomposition and canonical ordering logic is the upstream code. The compatibility forms,
//! the stream-safe process and the quick checks are removed.

#![forbid(unsafe_code)]
#![no_std]

mod decompose;
mod lookups;
mod normalize;
mod perfect_hash;
mod recompose;
mod tables;

pub use crate::recompose::Recompositions;
pub use crate::tables::UNICODE_VERSION;

/// The characters of `chars` in Unicode Normalization Form C.
///
/// This is canonical decomposition followed by canonical composition, as in UAX #15.
pub fn nfc<I: Iterator<Item = char>>(chars: I) -> Recompositions<I> {
    Recompositions::new_canonical(chars)
}

#[cfg(test)]
extern crate alloc;

#[cfg(test)]
mod tests {
    use super::{UNICODE_VERSION, nfc};
    use alloc::string::String;

    fn normalized(input: &str) -> String {
        nfc(input.chars()).collect()
    }

    #[test]
    fn table_version_is_unicode_16() {
        assert_eq!(UNICODE_VERSION, (16, 0, 0));
    }

    /// Fixed inputs and their expected NFC output. The outputs were checked against `unicode-normalization` 0.1.24.
    #[test]
    fn golden_outputs() {
        let cases: &[(&str, &str)] = &[
            ("", ""),
            ("plain ascii 123", "plain ascii 123"),
            // Composition of a base and a combining mark.
            ("A\u{30a}", "\u{c5}"),
            ("e\u{301}", "\u{e9}"),
            // Singleton decompositions.
            ("\u{212b}", "\u{c5}"),
            ("\u{2126}", "\u{3a9}"),
            // Hangul: jamo compose, syllables stay, and LV + T composes.
            ("\u{1100}\u{1161}", "\u{ac00}"),
            ("\u{1100}\u{1161}\u{11a8}", "\u{ac01}"),
            ("\u{ac00}\u{11a8}", "\u{ac01}"),
            ("\u{ac01}", "\u{ac01}"),
            ("\u{d7a3}", "\u{d7a3}"),
            // Devanagari: nukta forms are composition exclusions.
            ("\u{915}\u{93c}", "\u{915}\u{93c}"),
            ("\u{958}", "\u{915}\u{93c}"),
            ("\u{928}\u{93c}", "\u{929}"),
            // Hebrew niqqud: the presentation forms are exclusions, and the marks reorder by class.
            ("\u{fb2a}", "\u{5e9}\u{5c1}"),
            ("\u{5e9}\u{5c1}\u{5b4}", "\u{5e9}\u{5b4}\u{5c1}"),
            ("\u{5e9}\u{5b4}\u{5c1}", "\u{5e9}\u{5b4}\u{5c1}"),
            // Marks of different classes reorder, then compose with the base where a precomposed form exists.
            ("a\u{323}\u{307}", "\u{1ea1}\u{307}"),
            ("a\u{307}\u{323}", "\u{1ea1}\u{307}"),
            ("q\u{307}\u{323}", "q\u{323}\u{307}"),
            ("\u{1e9b}\u{323}", "\u{1e9b}\u{323}"),
            ("\u{1e0b}\u{323}", "\u{1e0d}\u{307}"),
            // A mark of the same class as the one before it is blocked.
            ("a\u{301}\u{301}", "\u{e1}\u{301}"),
            // A leading mark has no base.
            ("\u{301}a", "\u{301}a"),
            // Astral composition.
            ("\u{11099}\u{110ba}", "\u{1109a}"),
            ("\u{1d15e}", "\u{1d157}\u{1d165}"),
        ];
        for (input, expected) in cases {
            assert_eq!(normalized(input), *expected, "input {input:?}");
        }
    }

    #[test]
    fn output_is_a_fixed_point() {
        for input in [
            "A\u{30a}\u{323}",
            "\u{1100}\u{1161}\u{11a8}x",
            "\u{5e9}\u{5c1}\u{5b4}",
            "\u{2126}\u{301}",
        ] {
            let once = normalized(input);
            assert_eq!(normalized(&once), once, "input {input:?}");
        }
    }
}
