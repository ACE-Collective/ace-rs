//! What a signatures checkout says should exist: its hunts, the fields they use and how, and the
//! measured field docs. A site's [`SignatureReader`] reads it in its hunt languages and layout.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::Source;

/// What a hunt does with a field: a match field decides whether it fires, an observable field
/// becomes an alert observable, an output field is only shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Match,
    Observable,
    Output,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Match => "match",
            Role::Observable => "observable",
            Role::Output => "output",
        }
    }
}

/// How a hunt references a field, strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Structural,
    Template,
    Query,
    Inherited,
}

impl Tier {
    pub fn weight(self) -> u32 {
        match self {
            Tier::Structural => 3,
            Tier::Template => 2,
            Tier::Query | Tier::Inherited => 1,
        }
    }
}

/// One hunt's reference to one field of one source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldUsage {
    /// Relative to the checkout.
    pub hunt_path: String,
    pub hunt_uuid: Option<String>,
    pub hunt_name: String,
    pub enabled: bool,
    pub tier: Tier,
    pub detail: String,
}

impl FieldUsage {
    /// Whether the field becomes an alert observable.
    pub fn is_observable(&self) -> bool {
        self.detail.starts_with("observable_mapping")
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Hunt {
    pub name: String,
    pub uuid: Option<String>,
    /// Relative to the checkout.
    pub path: String,
    pub enabled: bool,
    /// The sources the hunt's query reads.
    pub sources: Vec<Source>,
    /// The sources its correlation queries read.
    pub correlated: Vec<Source>,
    /// Every query string the hunt runs, to tell computed field names from source fields.
    pub queries: String,
    /// Field name to role, for the fields the docs and usages know.
    pub roles: BTreeMap<String, Role>,
}

/// One field as a generated doc measured it.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DocField {
    pub populated: f64,
    pub shape: String,
    /// Value class to its share, for a field of mixed shapes.
    pub mixed_shapes: BTreeMap<String, f64>,
    /// Whether hunts used the field when the doc was generated.
    pub used_by_hunts: bool,
    /// The doc's whole entry, for the telemetry store.
    pub entry: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct SourceDoc {
    pub fields: BTreeMap<String, DocField>,
    pub sample_count: u64,
    /// Relative to the checkout.
    pub path: String,
    /// The doc without its fields: backend, scope, context, measured window, sample query.
    pub meta: serde_json::Value,
}

/// Source id to field name to the hunts' references.
pub type Usages = BTreeMap<String, BTreeMap<String, Vec<FieldUsage>>>;

#[derive(Debug, Clone, Default)]
pub struct Signatures {
    pub hunts: Vec<Hunt>,
    pub usages: Usages,
    /// Source id to its generated doc.
    pub docs: BTreeMap<String, SourceDoc>,
    /// Documented sources a check samples whether or not a hunt names them.
    pub documented: Vec<Source>,
    /// Sources a catalog says were never observed.
    pub unobserved: BTreeSet<String>,
    /// Sources a catalog lists, by id, with the catalog's notes about each (status, summary and the
    /// like), for the telemetry store.
    pub catalog: BTreeMap<String, (Source, serde_json::Value)>,
    /// The commit checked out, the hunts' version.
    pub revision: Option<String>,
}

pub trait SignatureReader: Send + Sync {
    /// Reads the hunts, docs and catalog of the checkout at `root`. A malformed hunt or doc is
    /// left out (and logged), never fatal.
    fn read(&self, root: &Path) -> Result<Signatures, String>;

    /// A source too broad to sample: a hunt names an index or repository but no datatype.
    fn unscoped(&self, source_id: &str) -> bool;

    /// Whether the source is one event type of a telemetry catalog rather than a feed of its own.
    fn catalog_event(&self, _source: &Source) -> bool {
        false
    }

    /// Whether `prefix` (`<backend>:<scope>`) is a view across every repository, whose sources no
    /// whole-scope hunt depends on.
    fn cross_scope_view(&self, prefix: &str) -> bool;
}
