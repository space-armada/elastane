//! Fixtures the audit tests share.

use std::collections::HashMap;

use grafeo::Value;

/// The properties of a `Memory` node whose body is its canonical ID.
pub fn node(cid: &str) -> HashMap<String, Value> {
    HashMap::from([
        ("canonical_id".to_owned(), Value::String(cid.into())),
        ("body".to_owned(), Value::String(cid.into())),
    ])
}
