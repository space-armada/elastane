# elastane-unicode16-nfc

Unicode 16 NFC, frozen.

The code is the canonical-composition path of [`unicode-normalization`](https://crates.io/crates/unicode-normalization) 0.1.24, with its Unicode 16 tables. It is licensed under MIT or Apache-2.0, as upstream is. See `LICENSE-MIT`, `LICENSE-APACHE` and `COPYRIGHT`.

It is frozen on purpose. The page slug recipe stores IDs built from NFC output. A newer `unicode-normalization` carries newer Unicode tables, and another crate in the build can pull it in. Cargo unifies compatible 0.1.x versions, so a pin on the upstream crate blocks those other crates. This crate keeps its own copy, so nothing outside it moves the output.

Removed from upstream: compatibility forms (NFKD and NFKC), NFD as a public API, the stream-safe process, the quick checks, CJK compatibility variants, and the tables only those read. The decompose, recompose and canonical ordering logic is unchanged, except that the Hangul code uses `char::from_u32` in place of unchecked conversions.

Do not update the tables. A change to them changes stored IDs.
