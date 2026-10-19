//! The property filter that search and list share.
//!
//! The filter is elastane's own type. It supports equality and membership in a list of
//! scalars. Grafeo's `$` operator maps never reach the wire, and a stored map is never read as
//! an operator, because matching happens here and not in grafeo's filter grammar.

use std::collections::{BTreeMap, HashMap};

use grafeo::Value;

use crate::json_value::json_to_grafeo;
use crate::{Error, Result};

/// One test on one property.
#[derive(Debug, Clone, PartialEq)]
pub enum FilterCondition {
    /// The stored value equals this scalar.
    Equals(Value),
    /// The stored value equals one of these scalars.
    OneOf(Vec<Value>),
}

impl FilterCondition {
    /// Whether `stored` satisfies this condition.
    ///
    /// Types compare exactly. A filter on `5` matches a stored `Int64(5)`, and not a stored
    /// `Float64(5.0)` or the string `"5"`.
    pub fn matches(&self, stored: &Value) -> bool {
        match self {
            Self::Equals(want) => stored == want,
            Self::OneOf(wants) => wants.iter().any(|want| stored == want),
        }
    }
}

/// A conjunction of property tests, keyed by fully qualified property name.
///
/// Keys are the names reads return, such as `meta.priority` or `frontmatter.author`. A node
/// matches when every key is present on it and satisfies its condition.
#[derive(Debug, Clone, PartialEq)]
pub struct MetadataFilter {
    conditions: BTreeMap<String, FilterCondition>,
}

impl MetadataFilter {
    /// A filter on one property equal to one scalar.
    pub fn equals(key: impl Into<String>, value: Value) -> Self {
        let mut conditions = BTreeMap::new();
        conditions.insert(key.into(), FilterCondition::Equals(value));
        Self { conditions }
    }

    /// Parses the wire form.
    ///
    /// Each value is a scalar (equality) or a list of scalars (membership). A map, a null and an
    /// empty list are refused, since each would silently match nothing. An empty map means no
    /// filter and returns `None`. The error names the first bad key in sorted order and never
    /// echoes a value.
    pub fn from_json(map: HashMap<String, serde_json::Value>) -> Result<Option<Self>> {
        if map.is_empty() {
            return Ok(None);
        }
        let sorted: BTreeMap<String, serde_json::Value> = map.into_iter().collect();
        let mut conditions = BTreeMap::new();
        for (key, value) in sorted {
            if key.is_empty() {
                return Err(Error::InvalidFilter("a filter key must not be empty".to_owned()));
            }
            let condition = match value {
                serde_json::Value::Array(items) => {
                    if items.is_empty() {
                        return Err(Error::InvalidFilter(format!(
                            "filter key `{key}`: the list of values is empty, so it would match nothing"
                        )));
                    }
                    let mut wants = Vec::with_capacity(items.len());
                    for item in items {
                        wants.push(scalar(&key, item)?);
                    }
                    FilterCondition::OneOf(wants)
                }
                other => FilterCondition::Equals(scalar(&key, other)?),
            };
            conditions.insert(key, condition);
        }
        Ok(Some(Self { conditions }))
    }

    /// Whether a node's properties satisfy every test.
    ///
    /// For nodes already in hand, such as graph-expansion neighbours. A key that is absent
    /// fails its test.
    pub fn matches_properties(&self, properties: &HashMap<String, Value>) -> bool {
        self.conditions
            .iter()
            .all(|(key, condition)| properties.get(key).is_some_and(|stored| condition.matches(stored)))
    }

    /// The tests, in key order.
    pub fn conditions(&self) -> impl Iterator<Item = (&str, &FilterCondition)> {
        self.conditions.iter().map(|(k, c)| (k.as_str(), c))
    }
}

fn scalar(key: &str, value: serde_json::Value) -> Result<Value> {
    match value {
        serde_json::Value::Object(_) => Err(Error::InvalidFilter(format!(
            "filter key `{key}`: a map cannot be matched. Use a string, number or boolean, or a list of them"
        ))),
        serde_json::Value::Null => Err(Error::InvalidFilter(format!(
            "filter key `{key}`: null cannot be matched. Use a string, number or boolean"
        ))),
        serde_json::Value::Array(_) => Err(Error::InvalidFilter(format!(
            "filter key `{key}`: a list may hold only strings, numbers and booleans"
        ))),
        other => Ok(json_to_grafeo(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: serde_json::Value) -> Result<Option<MetadataFilter>> {
        let map: HashMap<String, serde_json::Value> = serde_json::from_value(value).unwrap();
        MetadataFilter::from_json(map)
    }

    #[test]
    fn empty_map_means_no_filter() {
        assert!(parse(json!({})).unwrap().is_none());
    }

    #[test]
    fn scalar_becomes_equality_through_the_write_conversion() {
        let filter = parse(json!({ "meta.priority": 5 })).unwrap().unwrap();
        let (key, cond) = filter.conditions().next().unwrap();
        assert_eq!(key, "meta.priority");
        assert_eq!(cond, &FilterCondition::Equals(Value::Int64(5)));
        assert!(cond.matches(&Value::Int64(5)));
        assert!(!cond.matches(&Value::Float64(5.0)));
        assert!(!cond.matches(&Value::String("5".into())));
    }

    #[test]
    fn list_becomes_membership() {
        let filter = parse(json!({ "meta.tag": ["a", "b"] })).unwrap().unwrap();
        let (_, cond) = filter.conditions().next().unwrap();
        assert!(cond.matches(&Value::String("b".into())));
        assert!(!cond.matches(&Value::String("c".into())));
    }

    #[test]
    fn map_null_and_empty_list_are_refused_naming_the_key() {
        for bad in [json!({ "k": { "$gt": 1 } }), json!({ "k": null }), json!({ "k": [] })] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(err.contains("`k`"), "{err}");
        }
    }

    #[test]
    fn list_holding_a_map_or_list_is_refused() {
        assert!(parse(json!({ "k": [{ "a": 1 }] })).is_err());
        assert!(parse(json!({ "k": [[1]] })).is_err());
        assert!(parse(json!({ "k": ["ok", null] })).is_err());
    }

    #[test]
    fn empty_key_is_refused() {
        assert!(parse(json!({ "": 1 })).is_err());
    }

    #[test]
    fn a_refusal_never_echoes_the_value() {
        let err = parse(json!({ "k": { "secret-value": 1 } })).unwrap_err().to_string();
        assert!(!err.contains("secret-value"));
    }

    #[test]
    fn properties_must_satisfy_every_test() {
        let filter = parse(json!({ "a": 1, "b": ["x", "y"] })).unwrap().unwrap();
        let mut props = HashMap::new();
        props.insert("a".to_owned(), Value::Int64(1));
        assert!(!filter.matches_properties(&props));
        props.insert("b".to_owned(), Value::String("y".into()));
        assert!(filter.matches_properties(&props));
        props.insert("a".to_owned(), Value::Int64(2));
        assert!(!filter.matches_properties(&props));
    }

    #[test]
    fn a_stored_map_with_dollar_keys_is_not_an_operator() {
        let filter = parse(json!({ "k": 1 })).unwrap().unwrap();
        let (_, cond) = filter.conditions().next().unwrap();
        let stored = json_to_grafeo(json!({ "$gt": 0 }));
        assert!(!cond.matches(&stored));
    }
}
