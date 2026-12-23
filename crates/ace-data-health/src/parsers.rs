//! Parser changes and the hunts they reach.
//!
//! A platform's parsing can change with nothing changing on our side, so a renamed or re-typed
//! field can reach a hunt unannounced. Each [`watch`] pass lists the platform's parsers, keeps
//! the definition of every watched one, and for a changed one replays real events through the old
//! and new definitions, comparing them field by field. Each hunt reading the parser's data is then
//! listed with the changed fields it uses and what for: only a changed match or observable field
//! is a warning. When the replay cannot run, the fields the definition's text names stand in.
//!
//! The first pass is a baseline and reports nothing. Everything platform specific (listing,
//! definitions, sampling, which hunts read what) comes from a [`ParserProvider`]; the state the
//! caller persists between passes is this module's.

mod compare;
mod impact;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::{Digest, Sha1};

pub use compare::{FieldChange, Fields, Replay, ReplayField, ReplayedEvent, compare};
pub use impact::{AtRisk, HuntImpact, mentions, roles_from_signatures};

use crate::BoxFuture;
use crate::report::Severity;
use crate::signatures::{Hunt, Role, Signatures};

pub const SCHEMA_VERSION: u32 = 1;
pub const PINS_PER_RUN: usize = 15;
/// A parser seen writing somewhere stays watched this long after its last event, so a quiet feed
/// does not drop out between censuses.
const CENSUS_MEMORY: TimeDelta = TimeDelta::days(7);
const PIN_MAX_AGE: TimeDelta = TimeDelta::days(14);
const PIN_MIN_EVENTS: usize = 5;
/// A pin with fewer than [`PIN_MIN_EVENTS`] (a quiet or uniform feed) is retried this often.
const PIN_SPARSE_RETRY: TimeDelta = TimeDelta::days(1);
const HISTORY: TimeDelta = TimeDelta::days(90);
const MAX_CHANGED_FIELDS: usize = 40;

/// Parser to repository to parser version to events seen lately.
pub type Census = BTreeMap<String, BTreeMap<String, BTreeMap<String, u64>>>;
/// Parser to repository to when it was last seen there, over [`CENSUS_MEMORY`].
pub type Remembered = BTreeMap<String, BTreeMap<String, Seen>>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Seen {
    pub last_seen: DateTime<Utc>,
    pub versions: BTreeMap<String, u64>,
}

/// How a platform differs in ways the watch must know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Behavior {
    /// A replay re-reads events pinned before the change, so the watch keeps pins fresh.
    pub pins_events: bool,
    /// The census says which parser version parsed each event.
    pub census_versions: bool,
    /// A watched parser gone from the inventory was removed; otherwise it is just unwatched.
    pub absent_is_removed: bool,
    /// An edit that keeps the version label is shown with the definition's digest.
    pub label_revisions: bool,
    /// What `verified_by` says when the text stands in for a replay.
    pub text_source: &'static str,
}

impl Default for Behavior {
    fn default() -> Behavior {
        Behavior {
            pins_events: false,
            census_versions: true,
            absent_is_removed: true,
            label_revisions: false,
            text_source: "definition text",
        }
    }
}

/// One parser as the platform lists it.
#[derive(Debug, Clone, Default)]
pub struct Listed {
    pub name: String,
    pub id: Option<String>,
    pub version: String,
    /// Versions of the components that make up the parser, when it has several.
    pub versions: BTreeMap<String, String>,
    pub parser_type: Option<String>,
    pub vendor: Option<String>,
    pub connected: Option<bool>,
    pub changelog: String,
    /// Watched whether or not the census saw it.
    pub watched: bool,
    /// Counts as installed.
    pub listed: bool,
    /// Where its data is, when the census alone does not say.
    pub repos: Option<Vec<String>>,
    /// The provider's own, handed back to [`ParserProvider::definition`].
    pub handle: Value,
}

/// What a watched parser does, as of one read.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Definition {
    /// Changes exactly when parsing does; see [`digest`].
    pub sha: String,
    /// What a diff shows.
    pub text: String,
    /// The provider's own, for analysis and replay.
    pub doc: Value,
    pub fields_to_tag: Vec<String>,
}

/// What a change in the definitions says on its own, without events.
#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub fields: BTreeMap<String, FieldChange>,
    /// Something changed that names no field: any field may have moved.
    pub opaque: bool,
    /// Settings that only touch events received after the change, so a replay cannot show them.
    pub index_time_changed: Vec<String>,
}

/// Events read before a change, to read again after it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pin {
    pub pinned_at: DateTime<Utc>,
    pub repos: Vec<String>,
    pub count: usize,
    /// The provider's own.
    pub events: Value,
}

#[derive(Debug, Clone, Copy)]
pub struct ReplayRequest<'a> {
    pub parser: &'a str,
    pub old: &'a Definition,
    pub new: &'a Definition,
    /// Set for a platform that [pins events](Behavior::pins_events).
    pub pin: Option<&'a Pin>,
    pub now: DateTime<Utc>,
    /// A verification: sample more events than the watch does.
    pub thorough: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Replayed {
    pub events: Vec<ReplayedEvent>,
    /// Compare only these fields and the ones hunts reading the parser use; None compares all.
    pub relevant: Option<BTreeSet<String>>,
    pub missing_events: Option<u64>,
    pub pinned_at: Option<DateTime<Utc>>,
    /// The pinned events as they read now.
    pub repinned: Option<Pin>,
}

/// One platform's parsers: how to list them, read them, replay them and tell which hunts read them.
pub trait ParserProvider: Send + Sync {
    /// The platform id reported with every change.
    fn platform(&self) -> &str;

    fn behavior(&self) -> Behavior {
        Behavior::default()
    }

    /// Which parsers parsed events lately, and where. A failure is reported, not fatal.
    fn census(&self, now: DateTime<Utc>) -> BoxFuture<'_, Result<Census, String>>;

    /// Every parser, or every datatype hunts read on a platform without a parser list. A failure
    /// leaves nothing to compare.
    fn inventory<'a>(
        &'a self,
        census: &'a Remembered,
        signatures: &'a Signatures,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Vec<Listed>, String>>;

    /// The definition of a watched parser.
    fn definition<'a>(&'a self, listed: &'a Listed) -> BoxFuture<'a, Result<Definition, String>>;

    /// What changed between two definitions, given the lines of their unified diff.
    fn analyze(&self, old: &Definition, new: &Definition, diff: &[String]) -> Analysis;

    /// Real events parsed before and after the change.
    fn replay<'a>(&'a self, request: ReplayRequest<'a>) -> BoxFuture<'a, Result<Replayed, String>>;

    /// The name hunts use for a parsed field, or None for one that is never a change.
    fn replay_field(&self, raw: &str) -> Option<String> {
        Some(raw.to_owned())
    }

    /// Recent events of a parser, to re-read after a change. None when it had none.
    fn pin<'a>(
        &'a self,
        _parser: &'a str,
        _repos: &'a [String],
        _now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Option<Pin>, String>> {
        Box::pin(async { Ok(None) })
    }

    /// Whether the hunt reads the parser's data.
    fn reads(&self, hunt: &Hunt, parser: &str, repos: &[String]) -> bool;

    /// The role of each of `names` the hunt uses.
    fn field_roles(
        &self,
        hunt: &Hunt,
        signatures: &Signatures,
        names: &BTreeSet<String>,
    ) -> BTreeMap<String, Role> {
        roles_from_signatures(hunt, signatures, names)
    }
}

#[derive(Debug, Clone)]
pub struct WatchOptions {
    /// Replay this parser's last recorded change again instead of watching; changes no state.
    pub replay: Option<String>,
    /// Parsers whose events are (re)pinned per pass, beyond those that changed.
    pub pins_per_run: usize,
}

impl Default for WatchOptions {
    fn default() -> WatchOptions {
        WatchOptions {
            replay: None,
            pins_per_run: PINS_PER_RUN,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WatchOutcome {
    /// To persist and pass to the next pass. The previous state, when the pass failed.
    pub state: Value,
    pub report: ParserReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Newly watched.
    Added,
    Removed,
    Unwatched,
    /// A new version.
    Updated,
    /// Edited under the same version.
    Edited,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLines {
    pub added: usize,
    pub removed: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParserChange {
    pub kind: ChangeKind,
    pub platform: String,
    /// Stable for the same change.
    pub id: String,
    pub parser: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default)]
    pub parser_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_version: Option<String>,
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub repos: Vec<String>,
    /// None when no census says.
    #[serde(default)]
    pub events_on_new_version: Option<u64>,
    #[serde(default)]
    pub events_on_other_versions: Option<u64>,
    #[serde(default)]
    pub fields_to_tag_changed: Vec<String>,
    #[serde(default)]
    pub index_time_changed: Vec<String>,
    #[serde(default)]
    pub dynamic_fields_changed: bool,
    /// "replay", or the text that stood in for it.
    #[serde(default)]
    pub verified_by: Option<String>,
    #[serde(default)]
    pub replay: Option<Replay>,
    #[serde(default)]
    pub replay_error: Option<String>,
    #[serde(default)]
    pub diff_available: bool,
    /// The unified diff of the definitions.
    #[serde(default)]
    pub diff: Option<String>,
    #[serde(default)]
    pub diff_lines: DiffLines,
    #[serde(default)]
    pub changed_fields: Vec<String>,
    #[serde(default)]
    pub changed_fields_total: usize,
    #[serde(default)]
    pub hunts: Vec<HuntImpact>,
    #[serde(default)]
    pub detected_at: Option<DateTime<Utc>>,
}

impl ParserChange {
    fn new(
        kind: ChangeKind,
        platform: &str,
        parser: &str,
        id: String,
        now: DateTime<Utc>,
    ) -> ParserChange {
        ParserChange {
            kind,
            platform: platform.to_owned(),
            id,
            parser: parser.to_owned(),
            severity: Severity::Info,
            version: None,
            parser_type: None,
            old_version: None,
            new_version: None,
            changelog: String::new(),
            repos: Vec::new(),
            events_on_new_version: None,
            events_on_other_versions: None,
            fields_to_tag_changed: Vec::new(),
            index_time_changed: Vec::new(),
            dynamic_fields_changed: false,
            verified_by: None,
            replay: None,
            replay_error: None,
            diff_available: false,
            diff: None,
            diff_lines: DiffLines::default(),
            changed_fields: Vec::new(),
            changed_fields_total: 0,
            hunts: Vec::new(),
            detected_at: Some(now),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchedParser {
    pub platform: String,
    pub name: String,
    pub version: Option<String>,
    pub parser_type: Option<String>,
    pub vendor: Option<String>,
    pub connected: Option<bool>,
    pub repos: Vec<String>,
    pub last_seen: Option<DateTime<Utc>>,
    pub versions_seen: Vec<String>,
}

/// A parser's last change replayed again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verification {
    pub platform: String,
    pub parser: String,
    pub old_version: String,
    pub new_version: String,
    pub verified_at: DateTime<Utc>,
    pub repos: Vec<String>,
    pub replay: Replay,
    pub hunts: Vec<HuntImpact>,
    pub severity: Severity,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ParserReport {
    pub schema_version: u32,
    pub platform: String,
    pub checked_at: Option<DateTime<Utc>>,
    pub baseline: bool,
    pub parsers_listed: usize,
    pub parsers_watched: usize,
    pub unwatched_updates: usize,
    /// Parser to the repositories it writes.
    pub census: BTreeMap<String, Vec<String>>,
    /// Warnings first.
    pub changes: Vec<ParserChange>,
    pub errors: Vec<String>,
    pub watched: Vec<WatchedParser>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
    /// The pass could not run; `errors` says why and the state is unchanged.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub failed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    schema_version: u32,
    platform: String,
    checked_at: Option<DateTime<Utc>>,
    parsers: BTreeMap<String, Entry>,
    census: CensusState,
    pins: BTreeMap<String, Pin>,
    /// The pins the last replayed changes compared against, for verifications.
    previous_pins: BTreeMap<String, Pin>,
    /// Changes of the last [`HISTORY`], oldest first.
    history: Vec<ParserChange>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct CensusState {
    checked_at: Option<DateTime<Utc>>,
    parsers: Remembered,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Entry {
    id: Option<String>,
    version: String,
    versions: BTreeMap<String, String>,
    parser_type: Option<String>,
    vendor: Option<String>,
    connected: Option<bool>,
    changelog: String,
    listed: bool,
    watched: bool,
    repos: Vec<String>,
    definition: Option<Definition>,
    /// What the last change replaced.
    previous: Option<Previous>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Previous {
    version: String,
    versions: BTreeMap<String, String>,
    definition: Definition,
}

/// A definition's digest, for [`Definition::sha`].
pub fn digest(text: &str) -> String {
    Sha1::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn change_id(platform: &str, parts: &[&str]) -> String {
    let mut id = digest(&format!("{platform}:{}", parts.join(":")));
    id.truncate(16);
    id
}

fn short(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

/// One watch pass, or with [`WatchOptions::replay`] a verification. `state` is what the previous
/// pass returned, or null before the first.
pub async fn watch(
    provider: &dyn ParserProvider,
    state: Value,
    signatures: &Signatures,
    options: &WatchOptions,
) -> WatchOutcome {
    watch_at(provider, state, signatures, options, Utc::now()).await
}

async fn watch_at(
    provider: &dyn ParserProvider,
    state: Value,
    signatures: &Signatures,
    options: &WatchOptions,
    now: DateTime<Utc>,
) -> WatchOutcome {
    let pass = Pass {
        provider,
        signatures,
        now,
        behavior: provider.behavior(),
    };
    let outcome = match load(&state, provider.platform()) {
        Err(e) => Err(e),
        Ok(previous) => match &options.replay {
            Some(name) => pass
                .verify(previous, name)
                .await
                .map(|report| (None, report)),
            None => pass
                .run(previous, options.pins_per_run)
                .await
                .and_then(|(next, report)| match serde_json::to_value(next) {
                    Ok(next) => Ok((Some(next), report)),
                    Err(e) => Err(format!("saving the state failed: {e}")),
                }),
        },
    };
    match outcome {
        Ok((next, report)) => WatchOutcome {
            state: next.unwrap_or(state),
            report,
        },
        Err(e) => {
            let report = ParserReport {
                errors: vec![e],
                failed: true,
                ..pass.report()
            };
            WatchOutcome { state, report }
        }
    }
}

fn load(state: &Value, platform: &str) -> Result<Option<State>, String> {
    if state.is_null() {
        return Ok(None);
    }
    let state = State::deserialize(state)
        .map_err(|e| format!("the stored parser state does not read: {e}"))?;
    if state.schema_version != SCHEMA_VERSION || state.platform != platform {
        return Err(format!(
            "the stored parser state is for {} schema {}, expected {platform} schema {SCHEMA_VERSION}",
            state.platform, state.schema_version
        ));
    }
    Ok(Some(state))
}

fn merge_census(
    remembered: Remembered,
    current: Option<&Census>,
    now: DateTime<Utc>,
) -> Remembered {
    let mut merged = Remembered::new();
    for (parser, repos) in remembered {
        for (repo, seen) in repos {
            if now - seen.last_seen <= CENSUS_MEMORY {
                merged.entry(parser.clone()).or_default().insert(repo, seen);
            }
        }
    }
    for (parser, repos) in current.into_iter().flatten() {
        for (repo, versions) in repos {
            let seen = Seen {
                last_seen: now,
                versions: versions.clone(),
            };
            merged
                .entry(parser.clone())
                .or_default()
                .insert(repo.clone(), seen);
        }
    }
    merged
}

/// Whether a component both sides have changed version: an upgrade rather than an edit.
fn upgraded(old: &Entry, new: &Entry) -> bool {
    if old.versions.is_empty() && new.versions.is_empty() {
        return old.version != new.version;
    }
    old.versions
        .iter()
        .any(|(k, v)| new.versions.get(k).is_some_and(|n| n != v))
}

fn pin_due(pin: Option<&Pin>, repos: &[String], now: DateTime<Utc>) -> bool {
    let Some(pin) = pin else {
        return true;
    };
    let age = now - pin.pinned_at;
    let moved = pin.repos.iter().collect::<BTreeSet<_>>() != repos.iter().collect::<BTreeSet<_>>();
    age >= PIN_MAX_AGE || moved || (pin.count < PIN_MIN_EVENTS && age >= PIN_SPARSE_RETRY)
}

struct Pass<'a> {
    provider: &'a dyn ParserProvider,
    signatures: &'a Signatures,
    now: DateTime<Utc>,
    behavior: Behavior,
}

impl Pass<'_> {
    fn report(&self) -> ParserReport {
        ParserReport {
            schema_version: SCHEMA_VERSION,
            platform: self.provider.platform().to_owned(),
            checked_at: Some(self.now),
            ..ParserReport::default()
        }
    }

    async fn run(
        &self,
        previous: Option<State>,
        pins_per_run: usize,
    ) -> Result<(State, ParserReport), String> {
        let baseline = previous.is_none();
        let mut previous = previous.unwrap_or_default();
        let platform = self.provider.platform();
        let mut errors = Vec::new();

        let current = match self.provider.census(self.now).await {
            Ok(census) => Some(census),
            // the remembered repositories still apply
            Err(e) => {
                errors.push(format!("census failed: {e}"));
                None
            }
        };
        let remembered = merge_census(
            std::mem::take(&mut previous.census.parsers),
            current.as_ref(),
            self.now,
        );
        let mut listed = self
            .provider
            .inventory(&remembered, self.signatures, self.now)
            .await?;
        listed.sort_by(|a, b| a.name.cmp(&b.name));

        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        let mut changes = Vec::new();
        let mut changed = BTreeSet::new();
        let mut unwatched_updates = 0;
        for parser in listed.iter().filter(|p| !p.name.is_empty()) {
            let name = parser.name.as_str();
            let old = previous.parsers.get(name);
            let repos = parser.repos.clone().unwrap_or_else(|| {
                remembered
                    .get(name)
                    .map(|r| r.keys().cloned().collect())
                    .unwrap_or_default()
            });
            let mut entry = Entry {
                id: parser.id.clone(),
                version: parser.version.clone(),
                versions: parser.versions.clone(),
                parser_type: parser.parser_type.clone(),
                vendor: parser.vendor.clone(),
                connected: parser.connected,
                changelog: parser.changelog.clone(),
                listed: parser.listed,
                watched: parser.watched || remembered.contains_key(name),
                repos,
                definition: None,
                previous: old.and_then(|o| o.previous.clone()),
            };
            if !entry.watched {
                if let Some(old) = old {
                    if old.version != entry.version {
                        unwatched_updates += 1;
                    }
                    if old.watched {
                        let id = change_id(platform, &[name, "unwatched", &entry.version]);
                        let mut change =
                            ParserChange::new(ChangeKind::Unwatched, platform, name, id, self.now);
                        change.version = Some(entry.version.clone());
                        changes.push(change);
                    }
                }
                entries.insert(name.to_owned(), entry);
                continue;
            }
            let definition = match self.provider.definition(parser).await {
                Ok(definition) => definition,
                // keep the stored copy so the next pass retries this parser
                Err(e) => {
                    errors.push(format!("{name}: reading the definition failed: {e}"));
                    if let Some(old) = old {
                        entries.insert(name.to_owned(), old.clone());
                    }
                    continue;
                }
            };
            entry.definition = Some(definition.clone());
            if baseline {
                entries.insert(name.to_owned(), entry);
                continue;
            }
            let stored = old
                .filter(|o| o.watched)
                .and_then(|o| o.definition.as_ref().map(|d| (o, d)));
            let Some((old, old_definition)) = stored else {
                let id = change_id(
                    platform,
                    &[name, "added", &entry.version, short(&definition.sha)],
                );
                let mut change = ParserChange::new(ChangeKind::Added, platform, name, id, self.now);
                change.version = Some(entry.version.clone());
                change.parser_type = entry.parser_type.clone();
                change.repos = entry.repos.clone();
                changes.push(change);
                entries.insert(name.to_owned(), entry);
                continue;
            };
            if old.version != entry.version || old_definition.sha != definition.sha {
                entry.previous = Some(Previous {
                    version: old.version.clone(),
                    versions: old.versions.clone(),
                    definition: old_definition.clone(),
                });
                changed.insert(name.to_owned());
                let versions = current.as_ref().map(|c| c.get(name));
                let pin = previous.pins.get(name).cloned();
                let (change, repinned) = self
                    .describe(
                        name,
                        old,
                        old_definition,
                        &entry,
                        &definition,
                        versions,
                        pin.as_ref(),
                    )
                    .await;
                changes.push(change);
                if let (Some(pin), Some(repinned)) = (pin, repinned) {
                    previous.previous_pins.insert(name.to_owned(), pin);
                    previous.pins.insert(name.to_owned(), repinned);
                }
            }
            entries.insert(name.to_owned(), entry);
        }

        for (name, old) in &previous.parsers {
            if !entries.contains_key(name) && old.watched {
                let (kind, word) = if self.behavior.absent_is_removed {
                    (ChangeKind::Removed, "removed")
                } else {
                    (ChangeKind::Unwatched, "unwatched")
                };
                let sha = old
                    .definition
                    .as_ref()
                    .map(|d| short(&d.sha))
                    .unwrap_or_default();
                let id = change_id(platform, &[name, word, &old.version, sha]);
                let mut change = ParserChange::new(kind, platform, name, id, self.now);
                change.version = Some(old.version.clone());
                changes.push(change);
            }
        }

        let mut pins = std::mem::take(&mut previous.pins);
        let mut previous_pins = std::mem::take(&mut previous.previous_pins);
        pins.retain(|name, _| entries.contains_key(name));
        previous_pins.retain(|name, _| entries.contains_key(name));
        if self.behavior.pins_events {
            errors.extend(
                self.refresh_pins(&mut pins, &entries, &changed, pins_per_run)
                    .await,
            );
        }

        changes.sort_by(|a, b| {
            (a.severity != Severity::Warning, &a.parser)
                .cmp(&(b.severity != Severity::Warning, &b.parser))
        });
        let mut history = std::mem::take(&mut previous.history);
        history.retain(|h| {
            h.detected_at.is_some_and(|at| self.now - at <= HISTORY)
                && changes.iter().all(|c| c.id != h.id)
        });
        history.extend(changes.iter().cloned());

        let watched: Vec<WatchedParser> = entries
            .iter()
            .filter(|(_, e)| e.watched)
            .map(|(name, e)| self.watched(name, e, remembered.get(name)))
            .collect();
        let mut census: BTreeMap<String, Vec<String>> = remembered
            .iter()
            .map(|(name, repos)| (name.clone(), repos.keys().cloned().collect()))
            .collect();
        census.extend(
            watched
                .iter()
                .filter(|w| !w.repos.is_empty())
                .map(|w| (w.name.clone(), w.repos.clone())),
        );
        let report = ParserReport {
            baseline,
            parsers_listed: entries.values().filter(|e| e.listed).count(),
            parsers_watched: watched.len(),
            unwatched_updates,
            census,
            changes,
            errors,
            watched,
            ..self.report()
        };
        let checked_at = if current.is_some() {
            Some(self.now)
        } else {
            previous.census.checked_at
        };
        let state = State {
            schema_version: SCHEMA_VERSION,
            platform: platform.to_owned(),
            checked_at: Some(self.now),
            parsers: entries,
            census: CensusState {
                checked_at,
                parsers: remembered,
            },
            pins,
            previous_pins,
            history,
        };
        Ok((state, report))
    }

    fn watched(
        &self,
        name: &str,
        entry: &Entry,
        seen: Option<&BTreeMap<String, Seen>>,
    ) -> WatchedParser {
        let seen = || seen.into_iter().flat_map(BTreeMap::values);
        WatchedParser {
            platform: self.provider.platform().to_owned(),
            name: name.to_owned(),
            version: Some(entry.version.clone()).filter(|v| !v.is_empty()),
            parser_type: entry.parser_type.clone(),
            vendor: entry.vendor.clone(),
            connected: entry.connected,
            repos: entry.repos.clone(),
            last_seen: seen().map(|s| s.last_seen).max(),
            versions_seen: seen()
                .flat_map(|s| s.versions.keys())
                .filter(|v| !v.is_empty())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .cloned()
                .collect(),
        }
    }

    /// The change from `old` to `new`, and the pin as it reads now when a replay re-read one.
    /// `versions` is None without a census, so whether the new version parses events is unknown.
    #[allow(clippy::too_many_arguments)]
    async fn describe(
        &self,
        name: &str,
        old: &Entry,
        old_definition: &Definition,
        new: &Entry,
        definition: &Definition,
        versions: Option<Option<&BTreeMap<String, BTreeMap<String, u64>>>>,
        pin: Option<&Pin>,
    ) -> (ParserChange, Option<Pin>) {
        let platform = self.provider.platform();
        let lines = compare::unified_diff(
            &old_definition.text,
            &definition.text,
            &format!("{name}@{}", old.version),
            &format!("{name}@{}", new.version),
        );
        let analysis = self.provider.analyze(old_definition, definition, &lines);
        let old_tags: BTreeSet<&String> = old_definition.fields_to_tag.iter().collect();
        let new_tags: BTreeSet<&String> = definition.fields_to_tag.iter().collect();
        let tag_changes: Vec<String> = old_tags
            .symmetric_difference(&new_tags)
            .map(|t| (*t).clone())
            .collect();

        let request = ReplayRequest {
            parser: name,
            old: old_definition,
            new: definition,
            pin,
            now: self.now,
            thorough: false,
        };
        let replayed = self.replay(request, &new.repos).await;
        let (replay, replay_error, repinned) = match replayed {
            Ok((replay, repinned)) => (Some(replay), None, repinned),
            // the definition text still gives a lead
            Err(e) => (None, Some(e), None),
        };

        let mut changes = match &replay {
            Some(replay) => replay.changes(),
            None => analysis.fields.clone(),
        };
        if replay.is_none() && analysis.opaque {
            for hunt in impact::dependent(self.provider, self.signatures, name, &new.repos) {
                let candidates = impact::hunt_fields(hunt, self.signatures);
                for field in self
                    .provider
                    .field_roles(hunt, self.signatures, &candidates)
                    .into_keys()
                {
                    changes.entry(field).or_insert(FieldChange::Changed);
                }
            }
        }
        for tag in &tag_changes {
            let field = self
                .provider
                .replay_field(tag)
                .unwrap_or_else(|| tag.clone());
            changes.insert(field, FieldChange::Changed);
        }
        let hunts = impact::hunt_impact(self.provider, self.signatures, name, &new.repos, &changes);

        let (on_new, on_other) = match versions.filter(|_| self.behavior.census_versions) {
            Some(repos) => {
                let counts = || repos.into_iter().flat_map(BTreeMap::values).flatten();
                (
                    Some(
                        counts()
                            .filter(|(v, _)| **v == new.version)
                            .map(|(_, n)| n)
                            .sum(),
                    ),
                    Some(
                        counts()
                            .filter(|(v, _)| **v != new.version)
                            .map(|(_, n)| n)
                            .sum(),
                    ),
                )
            }
            None => (None, None),
        };

        let kind = if upgraded(old, new) {
            ChangeKind::Updated
        } else {
            ChangeKind::Edited
        };
        let id = change_id(
            platform,
            &[
                name,
                &old.version,
                short(&old_definition.sha),
                &new.version,
                short(&definition.sha),
            ],
        );
        let mut change = ParserChange::new(kind, platform, name, id, self.now);
        change.severity = if hunts.iter().any(HuntImpact::breaks) {
            Severity::Warning
        } else {
            Severity::Info
        };
        change.parser_type = new.parser_type.clone();
        change.old_version = Some(old.version.clone());
        change.new_version = Some(
            if self.behavior.label_revisions && old.version == new.version {
                format!("{} (config {})", new.version, short(&definition.sha))
            } else {
                new.version.clone()
            },
        );
        change.changelog = new.changelog.clone();
        change.repos = new.repos.clone();
        change.events_on_new_version = on_new;
        change.events_on_other_versions = on_other;
        change.fields_to_tag_changed = tag_changes;
        change.index_time_changed = analysis.index_time_changed;
        change.dynamic_fields_changed = analysis.opaque;
        change.verified_by = Some(if replay.is_some() {
            "replay".to_owned()
        } else {
            self.behavior.text_source.to_owned()
        });
        change.replay = replay;
        change.replay_error = replay_error;
        change.diff_available = true;
        change.diff_lines = DiffLines {
            added: lines.iter().skip(2).filter(|l| l.starts_with('+')).count(),
            removed: lines.iter().skip(2).filter(|l| l.starts_with('-')).count(),
        };
        change.diff = Some(lines.join("\n"));
        change.changed_fields_total = changes.len();
        change.changed_fields = changes.into_keys().take(MAX_CHANGED_FIELDS).collect();
        change.hunts = hunts;
        (change, repinned)
    }

    /// Replays a change and compares the two parses.
    async fn replay(
        &self,
        request: ReplayRequest<'_>,
        repos: &[String],
    ) -> Result<(Replay, Option<Pin>), String> {
        if self.behavior.pins_events && request.pin.is_none() {
            return Err("no events were pinned before the change".to_owned());
        }
        let mut replayed = self.provider.replay(request).await?;
        let mut fields_compared = None;
        if let Some(mut relevant) = replayed.relevant.take() {
            let observed: BTreeSet<String> = replayed
                .events
                .iter()
                .flat_map(|e| e.before.iter().chain(&e.after))
                .flat_map(|fields| fields.keys())
                .filter(|k| !relevant.contains(*k))
                .cloned()
                .collect();
            let repos = request.pin.map_or(repos, |p| &p.repos);
            for hunt in impact::dependent(self.provider, self.signatures, request.parser, repos) {
                relevant.extend(
                    self.provider
                        .field_roles(hunt, self.signatures, &observed)
                        .into_keys(),
                );
            }
            for event in &mut replayed.events {
                for fields in event.before.iter_mut().chain(&mut event.after) {
                    fields.retain(|k, _| relevant.contains(k));
                }
            }
            fields_compared = Some(relevant.len());
        }
        let mut replay = compare(&replayed.events, |raw| self.provider.replay_field(raw));
        replay.missing_events = replayed.missing_events;
        replay.pinned_at = replayed.pinned_at;
        replay.fields_compared = fields_compared;
        Ok((replay, replayed.repinned))
    }

    /// Pins the watched parsers that have no pin, an old one, or one from before a change just
    /// replayed, those hunts read first, at most `budget` per pass beyond the changed ones.
    async fn refresh_pins(
        &self,
        pins: &mut BTreeMap<String, Pin>,
        entries: &BTreeMap<String, Entry>,
        changed: &BTreeSet<String>,
        budget: usize,
    ) -> Vec<String> {
        let mut due: Vec<_> = entries
            .iter()
            .filter(|(name, e)| {
                e.watched
                    && (changed.contains(*name) || pin_due(pins.get(*name), &e.repos, self.now))
            })
            .map(|(name, e)| {
                let read_by =
                    impact::dependent(self.provider, self.signatures, name, &e.repos).count();
                let pinned = pins.get(name).map(|p| p.pinned_at);
                (
                    !changed.contains(name),
                    std::cmp::Reverse(read_by),
                    pinned,
                    name,
                    &e.repos,
                )
            })
            .collect();
        due.sort();
        let mut errors = Vec::new();
        let mut spent = 0;
        for (unchanged, _, _, name, repos) in due {
            if unchanged {
                if spent >= budget {
                    break;
                }
                spent += 1;
            }
            match self.provider.pin(name, repos, self.now).await {
                Ok(Some(pin)) => {
                    pins.insert(name.clone(), pin);
                }
                Ok(None) => {}
                // retried next pass
                Err(e) => errors.push(format!("{name}: pinning events failed: {e}")),
            }
        }
        errors
    }

    async fn verify(&self, previous: Option<State>, name: &str) -> Result<ParserReport, String> {
        let state = previous.unwrap_or_default();
        let missing = || format!("no recorded change for parser {name:?}");
        let entry = state.parsers.get(name).ok_or_else(missing)?;
        let old = entry.previous.as_ref().ok_or_else(missing)?;
        let definition = entry.definition.as_ref().ok_or_else(|| {
            format!("the current definition of {name} is not stored; run the watch first")
        })?;
        let pin = state.previous_pins.get(name);
        if self.behavior.pins_events && pin.is_none() {
            return Err(format!(
                "no events of {name} were pinned before its last change"
            ));
        }
        let request = ReplayRequest {
            parser: name,
            old: &old.definition,
            new: definition,
            pin,
            now: self.now,
            thorough: true,
        };
        let (replay, _) = self.replay(request, &entry.repos).await?;
        let hunts = impact::hunt_impact(
            self.provider,
            self.signatures,
            name,
            &entry.repos,
            &replay.changes(),
        );
        let severity = if hunts.iter().any(HuntImpact::breaks) {
            Severity::Warning
        } else {
            Severity::Info
        };
        let verification = Verification {
            platform: self.provider.platform().to_owned(),
            parser: name.to_owned(),
            old_version: old.version.clone(),
            new_version: entry.version.clone(),
            verified_at: self.now,
            repos: entry.repos.clone(),
            replay,
            hunts,
            severity,
        };
        Ok(ParserReport {
            verification: Some(verification),
            ..self.report()
        })
    }
}
