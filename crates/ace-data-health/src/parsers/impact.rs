//! Which hunts a parser change reaches, and what each does with the changed fields.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{FieldChange, ParserProvider};
use crate::signatures::{Hunt, Role, Signatures};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AtRisk {
    pub field: String,
    pub role: Role,
    pub change: FieldChange,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HuntImpact {
    pub name: String,
    pub uuid: Option<String>,
    pub path: String,
    pub fields_at_risk: Vec<String>,
    pub at_risk: Vec<AtRisk>,
}

impl HuntImpact {
    /// Whether a field that decides if the hunt fires, or feeds its observables, is at risk.
    pub fn breaks(&self) -> bool {
        self.at_risk
            .iter()
            .any(|a| matches!(a.role, Role::Match | Role::Observable))
    }
}

/// Whether `text` names the field `name` on its own, not as part of a longer name.
pub fn mentions(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    !name.is_empty()
        && text.match_indices(name).any(|(at, _)| {
            !text[..at].chars().next_back().is_some_and(word)
                && !text[at + name.len()..].chars().next().is_some_and(word)
        })
}

/// The roles the signatures reader knows. A field it has no role for is graded by the hunt's
/// declared observables, and otherwise, if a query names it, as one it matches on: without
/// knowing the query language, a break cannot be ruled out.
pub fn roles_from_signatures(
    hunt: &Hunt,
    signatures: &Signatures,
    names: &BTreeSet<String>,
) -> BTreeMap<String, Role> {
    let used = |name: &str| {
        let usages: Vec<_> = signatures
            .usages
            .values()
            .filter_map(|fields| fields.get(name))
            .flatten()
            .filter(|u| u.hunt_path == hunt.path)
            .collect();
        if usages.iter().any(|u| u.is_observable()) {
            Some(Role::Observable)
        } else if mentions(&hunt.queries, name) {
            Some(Role::Match)
        } else {
            (!usages.is_empty()).then_some(Role::Output)
        }
    };
    names
        .iter()
        .filter_map(|name| {
            Some((
                name.clone(),
                hunt.roles.get(name).copied().or_else(|| used(name))?,
            ))
        })
        .collect()
}

/// Every field-like name in the hunt, for the provider to keep the ones it really uses.
pub(super) fn hunt_fields(hunt: &Hunt, signatures: &Signatures) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = hunt.roles.keys().cloned().collect();
    for fields in signatures.usages.values() {
        names.extend(
            fields
                .iter()
                .filter(|(_, u)| u.iter().any(|u| u.hunt_path == hunt.path))
                .map(|(name, _)| name.clone()),
        );
    }
    names.extend(
        hunt.queries
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .filter(|t| {
                t.len() >= 2 && t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            })
            .map(str::to_owned),
    );
    names
}

pub(super) fn dependent<'a>(
    provider: &'a dyn ParserProvider,
    signatures: &'a Signatures,
    parser: &'a str,
    repos: &'a [String],
) -> impl Iterator<Item = &'a Hunt> {
    signatures
        .hunts
        .iter()
        .filter(move |h| h.enabled && provider.reads(h, parser, repos))
}

/// Each hunt reading the parser's data with the changed fields it uses. An added field cannot
/// break a hunt, so only removed and changed ones are at risk.
pub(super) fn hunt_impact(
    provider: &dyn ParserProvider,
    signatures: &Signatures,
    parser: &str,
    repos: &[String],
    changes: &BTreeMap<String, FieldChange>,
) -> Vec<HuntImpact> {
    let risky: BTreeSet<String> = changes
        .iter()
        .filter(|(_, c)| **c != FieldChange::Added)
        .map(|(n, _)| n.clone())
        .collect();
    let mut affected: Vec<HuntImpact> = dependent(provider, signatures, parser, repos)
        .map(|hunt| {
            let at_risk: Vec<AtRisk> = provider
                .field_roles(hunt, signatures, &risky)
                .into_iter()
                .filter_map(|(field, role)| {
                    let change = *changes.get(&field)?;
                    Some(AtRisk {
                        field,
                        role,
                        change,
                    })
                })
                .collect();
            HuntImpact {
                name: hunt.name.clone(),
                uuid: hunt.uuid.clone(),
                path: hunt.path.clone(),
                fields_at_risk: at_risk.iter().map(|a| a.field.clone()).collect(),
                at_risk,
            }
        })
        .collect();
    affected.sort_by(|a, b| {
        (!a.breaks(), a.at_risk.is_empty(), &a.name).cmp(&(
            !b.breaks(),
            b.at_risk.is_empty(),
            &b.name,
        ))
    });
    affected
}
