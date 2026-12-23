//! A source a check samples.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One source: its id (`<backend>:<scope>:<datatype>[#filter]`, stable for an unchanged scope), the
/// backend that queries it and that backend's scope keys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub backend: String,
    #[serde(flatten)]
    pub scope: BTreeMap<String, Value>,
}

impl Source {
    pub fn new(id: impl Into<String>, backend: impl Into<String>) -> Source {
        Source {
            id: id.into(),
            backend: backend.into(),
            scope: BTreeMap::new(),
        }
    }

    /// Sets a scope key, leaving out a null or empty value.
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Source {
        let value = value.into();
        if !(value.is_null() || value.as_str() == Some("")) {
            self.scope.insert(key.to_owned(), value);
        }
        self
    }

    /// A scope key's text, if it is a non-empty string.
    pub fn text(&self, key: &str) -> Option<&str> {
        self.scope
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    }

    /// A scope key's values: a string is one value, a list its non-empty strings.
    pub fn list(&self, key: &str) -> Vec<String> {
        match self.scope.get(key) {
            Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_owned()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        }
    }
}
