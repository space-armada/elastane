//! The one JSON-to-property conversion that writes and filters share.

use std::collections::BTreeMap;
use std::sync::Arc;

use grafeo::Value;
use grafeo_common::types::PropertyKey;

/// Convert a `serde_json::Value` (the wire shape of metadata and filters) into its natural
/// `grafeo::Value`.
///
/// Every write path and every filter goes through this function. A value written as `5` and a
/// filter on `5` therefore both become `Int64(5)`.
///
/// The mapping is version-stable: JSON null/bool/string map directly; a JSON number is `Int64`
/// when it fits an `i64` and `Float64` otherwise (a `u64` above `i64::MAX` widens to `Float64`,
/// accepting the documented precision loss); arrays become `List` and objects become `Map`, both
/// recursively.
pub fn json_to_grafeo(value: serde_json::Value) -> Value {
    match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Int64(i)
            } else {
                // A u64 above i64::MAX, or any non-integral number: f64 is the
                // widest target the coercion contract commits to. `as_f64`
                // yields `Some` for every finite JSON number.
                Value::Float64(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::String(s.into()),
        serde_json::Value::Array(items) => Value::List(items.into_iter().map(json_to_grafeo).collect()),
        serde_json::Value::Object(map) => {
            let converted: BTreeMap<PropertyKey, Value> = map
                .into_iter()
                .map(|(k, v)| (PropertyKey::from(k), json_to_grafeo(v)))
                .collect();
            Value::Map(Arc::new(converted))
        }
    }
}
