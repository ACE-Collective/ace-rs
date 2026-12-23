//! What should exist, from a checkout's hunts and field docs: the sources, the hunts depending on
//! each, and the fields those hunts need (ace3's `runtime_health.Expectations`).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::judge::{Exposure, FieldBaseline, SourceContext};
use crate::profile::baseline_from_doc;
use crate::report::HuntRef;
use crate::signatures::{FieldUsage, Role, SignatureReader, Signatures, Tier};
use crate::source::Source;

pub struct Expectations<'a> {
    signatures: &'a Signatures,
    reader: &'a dyn SignatureReader,
    /// Every source a hunt reads, by id.
    sources: BTreeMap<String, Source>,
    /// Source id to the enabled hunts that read it.
    dependents: BTreeMap<String, BTreeSet<String>>,
    /// Hunts (by path) that read exactly one source: their fields can be pinned to it.
    single_source: HashSet<&'a str>,
    queries: BTreeMap<&'a str, &'a str>,
    roles: BTreeMap<&'a str, &'a BTreeMap<String, Role>>,
    hunt_refs: BTreeMap<&'a str, HuntRef>,
}

static PLAIN_FIELD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][\w.:-]*(\{\})?$").ok());

/// A name that can be a field in an event: not a template, a path through correlated data, a
/// `correlate_*` property, or one the query-variable convention marks as computed.
fn plain_field(name: &str) -> bool {
    PLAIN_FIELD.as_ref().is_some_and(|re| re.is_match(name))
        && !name.starts_with("my")
        && !name.starts_with("correlate_")
}

/// Whether the hunt's query assigns `name` itself, so the event never needed to carry it.
fn computed(name: &str, query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    let n = regex::escape(name);
    let patterns = [
        format!(r#"\bas\s+"?{n}\b"#),
        format!(r#"\bas\s*=\s*"?{n}\b"#),
        format!(r#"\b(?:output|outputnew)\s*=\s*"?{n}\b"#),
        format!(r"(?:^|[\s|,(]){n}\s*:="),
        format!(r"\(\?<{n}>"),
        format!(r"\beval\s+{n}\s*="),
        format!(r"\b(?:eval|fillnull|strcat)\b[^|]*?[,\s]{n}\s*="),
    ];
    patterns.iter().any(|p| {
        regex::RegexBuilder::new(p)
            .case_insensitive(true)
            .build()
            .is_ok_and(|re| re.is_match(query))
    })
}

/// The ids whose hunts also read `source_id`: its unfiltered base, its datatypes' own ids, and,
/// outside a cross-scope view, the hunts over its whole index or repository.
fn dependent_ids(reader: &dyn SignatureReader, source_id: &str) -> Vec<String> {
    let base = source_id.split('#').next().unwrap_or(source_id);
    let mut ids = vec![source_id.to_owned()];
    if base != source_id {
        ids.push(base.to_owned());
    }
    let (prefix, datatype) = base.rsplit_once(':').unwrap_or(("", base));
    if datatype.contains('+') {
        ids.extend(
            datatype
                .split('+')
                .map(|member| format!("{prefix}:{member}")),
        );
    }
    if datatype != "?" && !reader.cross_scope_view(prefix) {
        ids.push(format!("{prefix}:?"));
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    ids
}

/// The ids a hunt referencing a field of `source_id` may be indexed under: the source, its
/// unfiltered base, its datatypes' own ids, and a hunt over its whole index or repository.
fn usage_ids(source_id: &str) -> Vec<String> {
    let base = source_id.split('#').next().unwrap_or(source_id);
    let mut ids = vec![source_id.to_owned()];
    if base != source_id {
        ids.push(base.to_owned());
    }
    let (prefix, datatype) = base.rsplit_once(':').unwrap_or(("", base));
    if datatype.contains('+') {
        ids.extend(
            datatype
                .split('+')
                .map(|member| format!("{prefix}:{member}")),
        );
    }
    if datatype != "?" {
        ids.push(format!("{prefix}:?"));
    }
    ids
}

fn field_ids(source_id: &str) -> Vec<String> {
    let (prefix, datatype) = source_id.rsplit_once(':').unwrap_or(("", source_id));
    let mut ids = vec![source_id.to_owned()];
    if datatype == "None" || datatype == "*" {
        ids.push(format!("{prefix}:?"));
    }
    ids
}

impl<'a> Expectations<'a> {
    pub fn build(signatures: &'a Signatures, reader: &'a dyn SignatureReader) -> Expectations<'a> {
        let mut expectations = Expectations {
            signatures,
            reader,
            sources: BTreeMap::new(),
            dependents: BTreeMap::new(),
            single_source: HashSet::new(),
            queries: BTreeMap::new(),
            roles: BTreeMap::new(),
            hunt_refs: BTreeMap::new(),
        };
        for hunt in &signatures.hunts {
            expectations.queries.insert(&hunt.path, &hunt.queries);
            if !hunt.name.is_empty() {
                expectations.roles.insert(&hunt.name, &hunt.roles);
                expectations.hunt_refs.insert(
                    &hunt.name,
                    HuntRef {
                        name: hunt.name.clone(),
                        uuid: hunt.uuid.clone(),
                        path: Some(hunt.path.clone()),
                    },
                );
            }
            let read = hunt.sources.iter().chain(&hunt.correlated);
            for source in read.clone() {
                expectations
                    .sources
                    .entry(source.id.clone())
                    .or_insert_with(|| source.clone());
            }
            if hunt.sources.len() == 1 {
                expectations.single_source.insert(&hunt.path);
            }
            if hunt.enabled && !hunt.name.is_empty() {
                for source in read {
                    expectations
                        .dependents
                        .entry(source.id.clone())
                        .or_default()
                        .insert(hunt.name.clone());
                }
            }
        }
        expectations
    }

    /// Every source the hunts reference, plus every documented source no hunt names, by id; why
    /// one was left out goes to `notes`.
    pub fn all_sources(&mut self, notes: &mut Vec<String>) -> Vec<Source> {
        let documented: HashSet<&str> = self
            .signatures
            .documented
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        let mut sources: BTreeMap<String, Source> = BTreeMap::new();
        for source in self.sources.values() {
            if self.reader.unscoped(&source.id) {
                notes.push(format!(
                    "skipping {}: hunts name no kind of event to sample",
                    source.id
                ));
                continue;
            }
            if !documented.contains(source.id.as_str())
                && self.dependent_hunts(&source.id).is_empty()
            {
                notes.push(format!(
                    "skipping {}: only disabled hunts read it",
                    source.id
                ));
                continue;
            }
            sources.insert(source.id.clone(), source.clone());
        }
        for side in &self.signatures.documented {
            if !sources.contains_key(&side.id) && !self.reader.unscoped(&side.id) {
                let source = self
                    .sources
                    .entry(side.id.clone())
                    .or_insert_with(|| side.clone());
                sources.insert(side.id.clone(), source.clone());
            }
        }
        sources.into_values().collect()
    }

    fn match_fields(&self, hunt: &str) -> BTreeSet<&str> {
        self.roles
            .get(hunt)
            .map(|roles| {
                roles
                    .iter()
                    .filter(|(_, r)| **r == Role::Match)
                    .map(|(n, _)| n.as_str())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether a hunt that names this source's repository or index but no datatype can match on it.
    fn reads(&self, hunt: &str, source_id: &str) -> bool {
        let matched = self.match_fields(hunt);
        if matched.is_empty() {
            return true;
        }
        self.signatures
            .docs
            .get(source_id)
            .is_some_and(|doc| matched.iter().any(|name| doc.fields.contains_key(*name)))
    }

    /// The strongest role `name` plays across the hunts.
    fn role<'b>(&self, hunts: impl IntoIterator<Item = &'b str>, name: &str) -> Option<Role> {
        hunts
            .into_iter()
            .filter_map(|h| self.roles.get(h).and_then(|r| r.get(name)).copied())
            .min()
    }

    fn observed(&self, source_id: &str) -> bool {
        !self.signatures.unobserved.contains(source_id)
    }

    fn usages(&self, source_id: &str) -> impl Iterator<Item = (&'a String, &'a Vec<FieldUsage>)> {
        self.signatures.usages.get(source_id).into_iter().flatten()
    }

    /// Enabled hunts that read this source, its unfiltered base, or its whole index or repository.
    pub fn dependent_hunts(&self, source_id: &str) -> Vec<String> {
        let mut names: BTreeSet<String> = BTreeSet::new();
        for candidate in dependent_ids(self.reader, source_id) {
            let mut found: BTreeSet<&str> = self
                .dependents
                .get(&candidate)
                .into_iter()
                .flatten()
                .map(String::as_str)
                .collect();
            found.extend(
                self.usages(&candidate)
                    .flat_map(|(_, usages)| usages)
                    .filter(|u| u.enabled && !u.hunt_name.is_empty())
                    .map(|u| u.hunt_name.as_str()),
            );
            if candidate != source_id && candidate.ends_with(":?") {
                found.retain(|name| self.reads(name, source_id));
            }
            names.extend(found.into_iter().map(str::to_owned));
        }
        names.into_iter().collect()
    }

    /// Fields the hunts declare for this source, ignoring include boilerplate. A source scoped by
    /// an extra filter shares its hunts with the unfiltered one, so it has no expectations.
    fn hunt_fields(&self, source_id: &str, hunt_path: Option<&str>) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        if source_id.contains('#') {
            return found;
        }
        for candidate in field_ids(source_id) {
            for (name, usages) in self.usages(&candidate) {
                if !plain_field(name) {
                    continue;
                }
                let declared = usages.iter().any(|u| {
                    u.enabled
                        && u.tier == Tier::Structural
                        && hunt_path.is_none_or(|p| p == u.hunt_path)
                        && self.single_source.contains(u.hunt_path.as_str())
                        && !computed(
                            name,
                            self.queries
                                .get(u.hunt_path.as_str())
                                .copied()
                                .unwrap_or(""),
                        )
                });
                if declared {
                    found.insert(name.clone());
                }
            }
        }
        found
    }

    /// Hunt-declared fields, plus the fields the doc marks as used by hunts that a hunt still uses.
    pub fn expected_fields(&self, source_id: &str, hunt_path: Option<&str>) -> Vec<String> {
        let mut names = self.hunt_fields(source_id, hunt_path);
        if hunt_path.is_none()
            && let Some(doc) = self.signatures.docs.get(source_id)
        {
            names.extend(
                doc.fields
                    .iter()
                    .filter(|(name, f)| {
                        f.used_by_hunts && plain_field(name) && self.still_used(source_id, name)
                    })
                    .map(|(name, _)| name.clone()),
            );
        }
        names.into_iter().collect()
    }

    /// An enabled hunt still references the field, so a doc's `used_by` from its last refresh counts.
    fn still_used(&self, source_id: &str, name: &str) -> bool {
        usage_ids(source_id).iter().any(|id| {
            self.signatures
                .usages
                .get(id)
                .and_then(|fields| fields.get(name))
                .is_some_and(|u| u.iter().any(|u| u.enabled))
        })
    }

    fn source_exposure(&self, source_id: &str) -> Exposure {
        let hunts = self.dependent_hunts(source_id);
        if hunts.is_empty() {
            return Exposure::default();
        }
        let (mut weight, mut observable) = (1, false);
        for candidate in dependent_ids(self.reader, source_id) {
            for usage in self
                .usages(&candidate)
                .flat_map(|(_, u)| u)
                .filter(|u| u.enabled)
            {
                weight = weight.max(usage.tier.weight());
                observable |= usage.is_observable();
            }
        }
        Exposure {
            hunts: hunts.len(),
            top_weight: weight,
            observable,
            role: None,
        }
    }

    fn field_exposure(&self, source_id: &str, name: &str) -> Exposure {
        let usages: Vec<&FieldUsage> = field_ids(source_id)
            .iter()
            .filter_map(|c| self.signatures.usages.get(c).and_then(|f| f.get(name)))
            .flatten()
            .filter(|u| u.enabled)
            .collect();
        let Some(weight) = usages.iter().map(|u| u.tier.weight()).max() else {
            return Exposure::default();
        };
        let hunts: HashSet<&str> = usages
            .iter()
            .map(|u| u.hunt_uuid.as_deref().unwrap_or(&u.hunt_path))
            .collect();
        let names: BTreeSet<&str> = usages.iter().map(|u| u.hunt_name.as_str()).collect();
        Exposure {
            hunts: hunts.len(),
            top_weight: weight,
            observable: usages.iter().any(|u| u.is_observable()),
            role: self.role(names, name),
        }
    }

    /// Every field an enabled hunt reading this source uses, with each hunt and its role, whether
    /// or not a sample carries the field.
    pub fn catalog_event(&self, source: &Source) -> bool {
        self.reader.catalog_event(source)
    }

    pub fn field_usage(&self, source_id: &str) -> BTreeMap<String, Vec<serde_json::Value>> {
        let mut found: BTreeMap<String, BTreeMap<String, serde_json::Value>> = BTreeMap::new();
        for candidate in dependent_ids(self.reader, source_id) {
            for (name, usages) in self.usages(&candidate) {
                if !plain_field(name) {
                    continue;
                }
                for usage in usages
                    .iter()
                    .filter(|u| u.enabled && !u.hunt_name.is_empty())
                {
                    if candidate != source_id
                        && candidate.ends_with(":?")
                        && !self.reads(&usage.hunt_name, source_id)
                    {
                        continue;
                    }
                    let role = self
                        .roles
                        .get(usage.hunt_name.as_str())
                        .and_then(|r| r.get(name))
                        .map_or("", |r| r.as_str());
                    found.entry(name.clone()).or_default().insert(
                        usage.hunt_name.clone(),
                        serde_json::json!({"hunt": usage.hunt_name, "uuid": usage.hunt_uuid, "role": role}),
                    );
                }
            }
        }
        found
            .into_iter()
            .map(|(name, hunts)| (name, hunts.into_values().collect()))
            .collect()
    }

    pub fn context(&'a self, source_id: &str) -> Context<'a> {
        let dependents = self.dependent_hunts(source_id);
        let refs = dependents
            .iter()
            .map(|name| {
                self.hunt_refs
                    .get(name.as_str())
                    .cloned()
                    .unwrap_or_else(|| HuntRef {
                        name: name.clone(),
                        uuid: None,
                        path: None,
                    })
            })
            .collect();
        Context {
            expectations: self,
            source_id: source_id.to_owned(),
            expected: self.expected_fields(source_id, None),
            dependents,
            refs,
        }
    }
}

/// What the rules need to know about one source.
pub struct Context<'a> {
    expectations: &'a Expectations<'a>,
    source_id: String,
    expected: Vec<String>,
    dependents: Vec<String>,
    refs: Vec<HuntRef>,
}

impl SourceContext for Context<'_> {
    fn expected_fields(&self) -> &[String] {
        &self.expected
    }

    fn dependents(&self) -> &[String] {
        &self.dependents
    }

    fn dependent_refs(&self) -> &[HuntRef] {
        &self.refs
    }

    fn exposure(&self, field: Option<&str>) -> Exposure {
        match field {
            None => self.expectations.source_exposure(&self.source_id),
            Some(name) => self.expectations.field_exposure(&self.source_id, name),
        }
    }

    fn baseline(&self, field: &str) -> Option<FieldBaseline> {
        let doc = self.expectations.signatures.docs.get(&self.source_id)?;
        doc.fields
            .get(field)
            .map(|f| baseline_from_doc(f, doc.sample_count))
    }

    fn observed(&self) -> bool {
        self.expectations.observed(&self.source_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::{DocField, SourceDoc};

    struct CrossView;

    impl SignatureReader for CrossView {
        fn read(&self, _: &std::path::Path) -> Result<Signatures, String> {
            Ok(Signatures::default())
        }

        fn unscoped(&self, _: &str) -> bool {
            false
        }

        fn cross_scope_view(&self, prefix: &str) -> bool {
            prefix == "a:view"
        }
    }

    /// A doc's field a whole-view hunt still references stays expected, though that hunt doesn't
    /// depend on each of the view's sources.
    #[test]
    fn a_documented_field_a_view_wide_hunt_references_is_expected() {
        let mut signatures = Signatures::default();
        let used = DocField {
            used_by_hunts: true,
            ..DocField::default()
        };
        signatures.docs.insert(
            "a:view:Event".to_owned(),
            SourceDoc {
                fields: BTreeMap::from([("hash".to_owned(), used)]),
                ..SourceDoc::default()
            },
        );
        let usage = FieldUsage {
            hunt_path: "hunts/h.yaml".to_owned(),
            hunt_uuid: None,
            hunt_name: "H".to_owned(),
            enabled: true,
            tier: Tier::Query,
            detail: "referenced in query text".to_owned(),
        };
        signatures
            .usages
            .entry("a:view:?".to_owned())
            .or_default()
            .insert("hash".to_owned(), vec![usage]);
        let expectations = Expectations::build(&signatures, &CrossView);
        assert_eq!(expectations.expected_fields("a:view:Event", None), ["hash"]);
        assert!(expectations.dependent_hunts("a:view:Event").is_empty());
    }
}
