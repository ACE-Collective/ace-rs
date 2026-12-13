//! A user's GUI preferences (PLAN.md 5.7), ace3's `aceapi_v2/user_preferences` and its `UserPreference`
//! model: settings an analyst picks once and keeps across browsers and logins. A view's passing state,
//! such as a list's sort order, isn't one.
//!
//! Each key has a type that checks its value, `PreferenceKey::parse`, and a default, so every key has a
//! value for every user. A stored value is checked again when it's read, so a row a later release can't
//! read falls back to the default with a warning, as ace3's does, rather than breaking the page. 5.7 brings
//! `theme`, 5.8 `alert_sections` and 5.10 `manage_columns`; `alert_commonalities` keeps the alert list's
//! Commonalities panel (PLAN.md 7.23, decision 72), which ace3 keeps in the browser's storage.
//!
//! As in ace3, a preference is the caller's own: there's no user id to name, and it needs no grant,
//! since it changes only how the caller's own pages look. Setting or resetting one goes through
//! `Gate::write_own` with an audit row; ace3 writes none. Only a user has preferences. ace3 lets an API
//! key that inherits its owner's scope change its owner's, but here every key is refused, as the rest of
//! `/me` refuses keys (`users`). A set that changes nothing and a reset of a default have no row.

use std::collections::BTreeMap;

use ace_sdk::overlay::{WorkspaceStage, WorkspaceTrial};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::actor::Actor;
use crate::gate::{Audited, Change, Recorded, Target};
use crate::users::as_user;
use crate::{Service, ServiceError};

/// A preference's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PreferenceKey {
    Theme,
    AlertSections,
    ManageColumns,
    AlertCommonalities,
    Workspace,
}

impl PreferenceKey {
    /// Every key, in the order a list of them is given.
    pub const ALL: &'static [PreferenceKey] = &[
        PreferenceKey::Theme,
        PreferenceKey::AlertSections,
        PreferenceKey::ManageColumns,
        PreferenceKey::AlertCommonalities,
        PreferenceKey::Workspace,
    ];

    pub fn name(self) -> &'static str {
        match self {
            PreferenceKey::Theme => "theme",
            PreferenceKey::AlertSections => "alert_sections",
            PreferenceKey::ManageColumns => "manage_columns",
            PreferenceKey::AlertCommonalities => "alert_commonalities",
            PreferenceKey::Workspace => "workspace",
        }
    }

    /// The key with this name, or None for a name no key has.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|key| key.name() == name)
    }

    /// What a user who never set this key has.
    pub fn default_value(self) -> PreferenceValue {
        match self {
            PreferenceKey::Workspace => PreferenceValue::Workspace(WorkspacePreference::default()),
            PreferenceKey::Theme => PreferenceValue::Theme(ThemePreference::default()),
            PreferenceKey::AlertSections => {
                PreferenceValue::AlertSections(AlertSectionsPreference::default())
            }
            PreferenceKey::ManageColumns => {
                PreferenceValue::ManageColumns(ManageColumnsPreference::default())
            }
            PreferenceKey::AlertCommonalities => {
                PreferenceValue::AlertCommonalities(CommonalitiesPreference::default())
            }
        }
    }

    /// Checks a value for this key, as ace3's schema for it does, filling in what it leaves out. A field
    /// the key doesn't have is refused, as ace3's `extra="forbid"` is.
    pub fn parse(self, value: Value) -> Result<PreferenceValue, ServiceError> {
        let invalid = |error: serde_json::Error| {
            ServiceError::InvalidRequest(format!("not a {} preference: {error}", self.name()))
        };
        // serde would take a struct's fields from an array too.
        if !value.is_object() {
            return Err(ServiceError::InvalidRequest(format!(
                "a {} preference is a JSON object",
                self.name()
            )));
        }
        match self {
            PreferenceKey::Workspace => serde_json::from_value(value)
                .map(PreferenceValue::Workspace)
                .map_err(invalid),
            PreferenceKey::Theme => serde_json::from_value(value)
                .map(PreferenceValue::Theme)
                .map_err(invalid),
            PreferenceKey::AlertSections => serde_json::from_value(value)
                .map(PreferenceValue::AlertSections)
                .map_err(invalid),
            PreferenceKey::ManageColumns => {
                serde_json::from_value::<ManageColumnsPreference>(value)
                    .map(|columns| PreferenceValue::ManageColumns(columns.normalized()))
                    .map_err(invalid)
            }
            PreferenceKey::AlertCommonalities => {
                serde_json::from_value::<CommonalitiesPreference>(value)
                    .map(|panel| PreferenceValue::AlertCommonalities(panel.normalized()))
                    .map_err(invalid)
            }
        }
    }
}

impl std::fmt::Display for PreferenceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A preference's value, checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum PreferenceValue {
    Theme(ThemePreference),
    AlertSections(AlertSectionsPreference),
    ManageColumns(ManageColumnsPreference),
    AlertCommonalities(CommonalitiesPreference),
    Workspace(WorkspacePreference),
}

impl PreferenceValue {
    pub fn key(&self) -> PreferenceKey {
        match self {
            PreferenceValue::Workspace(_) => PreferenceKey::Workspace,
            PreferenceValue::Theme(_) => PreferenceKey::Theme,
            PreferenceValue::AlertSections(_) => PreferenceKey::AlertSections,
            PreferenceValue::ManageColumns(_) => PreferenceKey::ManageColumns,
            PreferenceValue::AlertCommonalities(_) => PreferenceKey::AlertCommonalities,
        }
    }

    /// The value as JSON, as it's stored and as the API gives it.
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).expect("a preference is JSON")
    }
}

/// An unset choice follows the configured default. An ID can outlive its workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePreference {
    #[serde(default, deserialize_with = "workspace_id")]
    pub id: Option<String>,
}

fn workspace_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let id = Option::<String>::deserialize(deserializer)?;
    if id.as_deref().is_some_and(|id| {
        !(1..=64).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    }) {
        return Err(serde::de::Error::custom(
            "a workspace ID is 1 to 64 of a-z, 0-9, - and _",
        ));
    }
    Ok(id)
}

/// ace3's `ThemePreference`: the GUI's look.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThemePreference {
    #[serde(default)]
    pub mode: Theme,
}

/// ace3's `AlertSectionsPreference`: which collapsible sections of the alert page start open for this
/// analyst, by section id, true for open. A section it doesn't list starts the way the page defaults it,
/// so a section a later release adds isn't changed by earlier choices. As in ace3, ids aren't checked
/// against a list, since templates name them, but each is 1 to 64 of `a-z`, `0-9` and `_`, and there
/// are at most `MAX_ALERT_SECTIONS`, so a client can't grow the row without limit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertSectionsPreference {
    #[serde(default, deserialize_with = "section_choices")]
    pub sections: BTreeMap<String, bool>,
}

/// The most sections `alert_sections` holds, as ace3's `max_length`.
pub const MAX_ALERT_SECTIONS: usize = 100;

/// Whether a name is a section id: ace3's `^[a-z0-9_]{1,64}$`.
pub fn is_section_id(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn section_choices<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, bool>, D::Error> {
    let sections = BTreeMap::<String, bool>::deserialize(deserializer)?;
    if sections.len() > MAX_ALERT_SECTIONS {
        return Err(serde::de::Error::custom(format!(
            "at most {MAX_ALERT_SECTIONS} sections"
        )));
    }
    if let Some(bad) = sections.keys().find(|name| !is_section_id(name)) {
        return Err(serde::de::Error::custom(format!(
            "{bad:?} isn't a section id, which is 1 to 64 of a-z, 0-9 and _"
        )));
    }
    Ok(sections)
}

/// The alert list's Commonalities panel (PLAN.md 7.23, decision 72): whether it's shown and the
/// observables it doesn't group by, each `type:value`, ace3's `ace.commonalities.shown` and
/// `ace.commonalities.ignore`, which its script keeps in the browser's storage. Here it's the analyst's
/// across browsers, as their other preferences are. At most `commonalities::MAX_IGNORED` ignored, each 1
/// to `MAX_IGNORE_SPEC_CHARS` characters with no NUL; one named twice is kept once, where it came first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommonalitiesPreference {
    #[serde(default)]
    pub shown: bool,
    #[serde(default, deserialize_with = "ignored_specs")]
    pub ignore: Vec<String>,
}

/// The longest ignored `type:value` the preference keeps.
pub const MAX_IGNORE_SPEC_CHARS: usize = 4096;

impl CommonalitiesPreference {
    pub fn normalized(mut self) -> Self {
        let mut seen = std::collections::HashSet::new();
        self.ignore.retain(|spec| seen.insert(spec.clone()));
        self
    }

    /// Whether this is what a user who never chose has: the panel hidden, nothing ignored.
    pub fn is_default(&self) -> bool {
        !self.shown && self.ignore.is_empty()
    }
}

fn ignored_specs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    let specs = Vec::<String>::deserialize(deserializer)?;
    let most = crate::commonalities::MAX_IGNORED;
    if specs.len() > most {
        return Err(serde::de::Error::custom(format!(
            "at most {most} ignored observables"
        )));
    }
    if let Some(bad) = specs.iter().find(|spec| {
        spec.is_empty() || spec.chars().count() > MAX_IGNORE_SPEC_CHARS || spec.contains('\0')
    }) {
        return Err(serde::de::Error::custom(format!(
            "{:?} isn't an ignored observable, which is 1 to {MAX_IGNORE_SPEC_CHARS} characters",
            bad.chars().take(64).collect::<String>()
        )));
    }
    Ok(specs)
}

/// One column the alert list can show, ace3's `ColumnSpec` (`saq/gui/manage_columns.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManageColumn {
    pub id: &'static str,
    pub label: &'static str,
    /// The order a click on its header sorts by, or None.
    pub sort: Option<crate::AlertSort>,
    /// Whether it's always shown. It can still move.
    pub required: bool,
}

/// The alert list's columns in their default order, ace3's. `remediation` (PLAN.md 5.16), `queue` and
/// `owner` are where ace3 has them, after the alert and before the disposition (PLAN.md 7.13 and 7.17).
/// `status` is the analysis state, as ace3's shows whether an alert is still being analyzed.
pub const MANAGE_COLUMNS: &[ManageColumn] = &[
    ManageColumn {
        id: "date",
        label: "Date",
        sort: Some(crate::AlertSort::AlertDate),
        required: false,
    },
    ManageColumn {
        id: "description",
        label: "Alert",
        sort: Some(crate::AlertSort::Description),
        required: true,
    },
    // the alert's email remediation coverage, ace3's: read for the page by the GUI, which needs
    // `remediation:read` for it
    ManageColumn {
        id: "remediation",
        label: "Remediation",
        sort: None,
        required: false,
    },
    ManageColumn {
        id: "queue",
        label: "Queue",
        sort: Some(crate::AlertSort::Queue),
        required: false,
    },
    ManageColumn {
        id: "owner",
        label: "Owner",
        sort: Some(crate::AlertSort::Owner),
        required: false,
    },
    ManageColumn {
        id: "disposition",
        label: "Disposition",
        sort: Some(crate::AlertSort::Disposition),
        required: false,
    },
    ManageColumn {
        id: "status",
        label: "Status",
        sort: None,
        required: false,
    },
];

/// ace3's `ManageColumnsPreference`: which of the alert list's columns show, and in what order. Two lists,
/// as in ace3, so a column a later release adds shows for everyone rather than looking hidden. Reading one
/// normalizes it as ace3's validators do: unknown ids dropped, repeats kept at their first place, every
/// column the order leaves out appended in default order, and `hidden` without required columns, in
/// default order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageColumnsPreference {
    #[serde(default)]
    pub order: Vec<String>,
    #[serde(default)]
    pub hidden: Vec<String>,
}

impl Default for ManageColumnsPreference {
    fn default() -> Self {
        ManageColumnsPreference {
            order: Vec::new(),
            hidden: Vec::new(),
        }
        .normalized()
    }
}

impl ManageColumnsPreference {
    pub fn normalized(self) -> Self {
        let known = |id: &str| MANAGE_COLUMNS.iter().find(|column| column.id == id);
        let mut order: Vec<String> = Vec::new();
        for id in self.order {
            if known(&id).is_some() && !order.contains(&id) {
                order.push(id);
            }
        }
        for column in MANAGE_COLUMNS {
            if !order.iter().any(|id| id == column.id) {
                order.push(column.id.to_owned());
            }
        }
        let hidden = MANAGE_COLUMNS
            .iter()
            .filter(|column| !column.required && self.hidden.iter().any(|id| id == column.id))
            .map(|column| column.id.to_owned())
            .collect();
        ManageColumnsPreference { order, hidden }
    }

    /// The columns shown, in order.
    pub fn visible(&self) -> Vec<&'static ManageColumn> {
        self.order
            .iter()
            .filter(|id| !self.hidden.contains(id))
            .filter_map(|id| MANAGE_COLUMNS.iter().find(|column| column.id == id))
            .collect()
    }
}

/// ace3's five themes. `System` follows the browser's `prefers-color-scheme`, so the page's stylesheet
/// resolves it, not the server. `Jd` is a high-contrast light theme and `Halloween` a dark one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
    Jd,
    Halloween,
}

impl Theme {
    pub const ALL: &'static [Theme] = &[
        Theme::System,
        Theme::Light,
        Theme::Dark,
        Theme::Jd,
        Theme::Halloween,
    ];

    /// The name stored, sent and put in the page.
    pub fn as_str(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
            Theme::Jd => "jd",
            Theme::Halloween => "halloween",
        }
    }

    /// The theme with this name.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|theme| theme.as_str() == name)
    }

    /// What a menu calls it: ace3's labels, without the emoji.
    pub fn label(self) -> &'static str {
        match self {
            Theme::System => "System",
            Theme::Light => "Light",
            Theme::Dark => "Dark",
            Theme::Jd => "JD",
            Theme::Halloween => "Halloween",
        }
    }
}

/// One preference of a user's, as they have it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preference {
    pub value: PreferenceValue,
    /// When the stored value last changed, or None when nothing is stored.
    pub updated_at: Option<DateTime<Utc>>,
    /// Whether this is the key's default rather than something the user set, which is also the case
    /// when the stored value is one this release can't read.
    pub is_default: bool,
}

impl Preference {
    fn default_for(key: PreferenceKey) -> Self {
        Preference {
            value: key.default_value(),
            updated_at: None,
            is_default: true,
        }
    }
}

/// A stored value in an audit row. Every variant is a closed type.
#[derive(Serialize)]
#[serde(untagged)]
enum Stored<'a> {
    Value {
        value: &'a PreferenceValue,
    },
    /// A stored value this release can't read, which a set or reset replaced.
    Unreadable {
        unreadable: bool,
    },
}

impl Recorded for Stored<'_> {}

/// A row's value checked against its key, or None when this release can't read it, with a warning.
fn read_row(user: Uuid, key: PreferenceKey, value: Value) -> Option<PreferenceValue> {
    match key.parse(value) {
        Ok(value) => Some(value),
        Err(error) => {
            tracing::warn!(%user, %key, "a stored preference can't be read, so the default applies: {error}");
            None
        }
    }
}

fn from_row(user: Uuid, key: PreferenceKey, value: Value, updated_at: DateTime<Utc>) -> Preference {
    match read_row(user, key, value) {
        Some(value) => Preference {
            value,
            updated_at: Some(updated_at),
            is_default: false,
        },
        None => Preference {
            value: key.default_value(),
            updated_at: Some(updated_at),
            is_default: true,
        },
    }
}

impl Service {
    /// Explicit stable IDs for callers without an overlay.
    pub fn with_workspace_ids(self, ids: impl IntoIterator<Item = &'static str>) -> Self {
        self.with_workspace_trials(ids.into_iter().map(|id| {
            (
                id,
                WorkspaceTrial {
                    stage: WorkspaceStage::Stable,
                    groups: Vec::new(),
                },
            )
        }))
    }

    /// Both web adapters use the same registered, enabled layouts.
    pub fn with_workspace_trials(
        mut self,
        trials: impl IntoIterator<Item = (&'static str, WorkspaceTrial)>,
    ) -> Self {
        self.workspace_trials = std::sync::Arc::new(trials.into_iter().collect());
        self
    }

    pub(crate) fn workspace_needs_groups(&self, id: &str) -> bool {
        id != "classic"
            && self
                .workspace_trials
                .get(id)
                .is_some_and(|t| t.stage == WorkspaceStage::Experimental && !t.groups.is_empty())
    }

    pub(crate) fn workspace_stage_with_groups(
        &self,
        id: &str,
        groups: &[(Uuid, String)],
    ) -> Option<WorkspaceStage> {
        use WorkspaceStage::*;
        if id == "classic" {
            return Some(Stable);
        }
        let trial = self.workspace_trials.get(id)?;
        match trial.stage {
            Experimental => groups
                .iter()
                .any(|(_, name)| trial.groups.contains(name))
                .then_some(Experimental),
            Preview | Stable | Deprecated => Some(trial.stage),
            Retired => None,
        }
    }

    async fn workspace_groups(&self, actor: &Actor, needed: bool) -> Vec<(Uuid, String)> {
        if needed && let Actor::User { id, .. } = actor {
            match self
                .gate
                .read_own(&|tx| Box::pin(crate::users::group_names(tx.conn(), Some(*id))))
                .await
            {
                Ok(names) => return names,
                Err(error) => tracing::error!(%actor, error = &error as &dyn std::error::Error,
                    "could not check workspace groups, excluding experimental workspaces"),
            }
        }
        Vec::new()
    }

    /// A pinned tab or a preference write needs only the requested layout.
    pub async fn workspace_stage(&self, actor: &Actor, id: &str) -> Option<WorkspaceStage> {
        let groups = self
            .workspace_groups(actor, self.workspace_needs_groups(id))
            .await;
        self.workspace_stage_with_groups(id, &groups)
    }

    /// A group change takes effect on the next request or alert stream refresh.
    pub async fn workspace_choices(&self, actor: &Actor) -> BTreeMap<&'static str, WorkspaceStage> {
        let mut choices = BTreeMap::from([("classic", WorkspaceStage::Stable)]);
        let needed = self
            .workspace_trials
            .keys()
            .any(|id| self.workspace_needs_groups(id));
        let groups = self.workspace_groups(actor, needed).await;
        for &id in self.workspace_trials.keys() {
            if let Some(stage) = self.workspace_stage_with_groups(id, &groups) {
                choices.insert(id, stage);
            }
        }
        choices
    }

    /// Every key's preference for the caller, defaults filled in, in `PreferenceKey::ALL`'s order. Only a
    /// user has preferences; it needs no grant.
    pub async fn preferences(&self, actor: &Actor) -> Result<Vec<Preference>, ServiceError> {
        let (user, _) = as_user(actor, "preferences")?;
        let user = user.0;
        let rows = self
            .gate
            .read_own(&|tx| {
                Box::pin(async move {
                    Ok(sqlx::query!(
                        "SELECT key, value, updated_at FROM service.user_preferences
                         WHERE user_id = $1",
                        user,
                    )
                    .fetch_all(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(PreferenceKey::ALL
            .iter()
            .map(|&key| {
                // A row under a key this release doesn't have isn't given, as in ace3.
                match rows.iter().find(|row| row.key == key.name()) {
                    Some(row) => from_row(user, key, row.value.clone(), row.updated_at),
                    None => Preference::default_for(key),
                }
            })
            .collect())
    }

    /// One of the caller's preferences, the default if they never set it.
    pub async fn preference(
        &self,
        actor: &Actor,
        key: PreferenceKey,
    ) -> Result<Preference, ServiceError> {
        let (user, _) = as_user(actor, "preference")?;
        let user = user.0;
        let row = self
            .gate
            .read_own(&|tx| {
                Box::pin(async move {
                    Ok(sqlx::query!(
                        "SELECT value, updated_at FROM service.user_preferences
                         WHERE user_id = $1 AND key = $2",
                        user,
                        key.name(),
                    )
                    .fetch_optional(tx.conn())
                    .await?)
                })
            })
            .await?;
        Ok(match row {
            Some(row) => from_row(user, key, row.value, row.updated_at),
            None => Preference::default_for(key),
        })
    }

    /// The theme a page is drawn in for this actor: the user's, or the default for anyone else, since
    /// only a user has preferences.
    pub async fn theme(&self, actor: &Actor) -> Result<Theme, ServiceError> {
        if !matches!(actor, Actor::User { .. }) {
            return Ok(Theme::default());
        }
        match self.preference(actor, PreferenceKey::Theme).await?.value {
            PreferenceValue::Theme(theme) => Ok(theme.mode),
            PreferenceValue::AlertSections(_)
            | PreferenceValue::ManageColumns(_)
            | PreferenceValue::Workspace(_)
            | PreferenceValue::AlertCommonalities(_) => Ok(Theme::default()),
        }
    }

    /// Which alert page sections start open for this actor: the user's choices, or none for anyone else.
    pub async fn alert_sections(
        &self,
        actor: &Actor,
    ) -> Result<BTreeMap<String, bool>, ServiceError> {
        if !matches!(actor, Actor::User { .. }) {
            return Ok(BTreeMap::new());
        }
        match self
            .preference(actor, PreferenceKey::AlertSections)
            .await?
            .value
        {
            PreferenceValue::AlertSections(sections) => Ok(sections.sections),
            PreferenceValue::Theme(_)
            | PreferenceValue::ManageColumns(_)
            | PreferenceValue::Workspace(_)
            | PreferenceValue::AlertCommonalities(_) => Ok(BTreeMap::new()),
        }
    }

    /// The alert list's columns for this actor: the user's choice, or the default for anyone else.
    pub async fn manage_columns(
        &self,
        actor: &Actor,
    ) -> Result<ManageColumnsPreference, ServiceError> {
        if !matches!(actor, Actor::User { .. }) {
            return Ok(ManageColumnsPreference::default());
        }
        match self
            .preference(actor, PreferenceKey::ManageColumns)
            .await?
            .value
        {
            PreferenceValue::ManageColumns(columns) => Ok(columns),
            PreferenceValue::Theme(_)
            | PreferenceValue::AlertSections(_)
            | PreferenceValue::Workspace(_)
            | PreferenceValue::AlertCommonalities(_) => Ok(ManageColumnsPreference::default()),
        }
    }

    /// The alert list's Commonalities panel for this actor: the user's, or the default for anyone else.
    pub async fn commonalities_preference(
        &self,
        actor: &Actor,
    ) -> Result<CommonalitiesPreference, ServiceError> {
        if !matches!(actor, Actor::User { .. }) {
            return Ok(CommonalitiesPreference::default());
        }
        match self
            .preference(actor, PreferenceKey::AlertCommonalities)
            .await?
            .value
        {
            PreferenceValue::AlertCommonalities(panel) => Ok(panel),
            PreferenceValue::Theme(_)
            | PreferenceValue::AlertSections(_)
            | PreferenceValue::Workspace(_)
            | PreferenceValue::ManageColumns(_) => Ok(CommonalitiesPreference::default()),
        }
    }

    /// Stores the caller's value for its key, replacing what was there. It needs no grant. Setting the
    /// value already stored changes nothing and has no row.
    pub async fn set_preference(
        &self,
        actor: &Actor,
        value: &PreferenceValue,
    ) -> Result<Preference, ServiceError> {
        Ok(Preference::set_preference(self, actor, value).await?.0)
    }

    /// Count a workspace change only when the save changed the stored value.
    pub async fn set_workspace_preference(
        &self,
        actor: &Actor,
        id: String,
    ) -> Result<bool, ServiceError> {
        let value = PreferenceValue::Workspace(WorkspacePreference { id: Some(id) });
        Ok(Preference::set_preference(self, actor, &value).await?.1)
    }
}

impl Preference {
    async fn set_preference(
        service: &Service,
        actor: &Actor,
        value: &PreferenceValue,
    ) -> Result<(Preference, bool), ServiceError> {
        let (user, _) = as_user(actor, "set_preference")?;
        if let PreferenceValue::Workspace(pref) = value
            && let Some(id) = pref.id.as_deref()
            && !matches!(
                service.workspace_stage(actor, id).await,
                Some(
                    WorkspaceStage::Stable | WorkspaceStage::Preview | WorkspaceStage::Experimental
                )
            )
        {
            return Err(ServiceError::InvalidRequest(
                "That workspace is unavailable.".into(),
            ));
        }
        let (user, key) = (user.0, value.key());
        let json = value.to_json();
        let json = &json;
        service
            .gate
            .write_own(actor, "set_preference", &|tx| {
                Box::pin(async move {
                    let stored = sqlx::query!(
                        "SELECT value, updated_at FROM service.user_preferences
                         WHERE user_id = $1 AND key = $2 FOR UPDATE",
                        user,
                        key.name(),
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    // FOR UPDATE cannot lock a missing row. If another first save
                    // won, keep its value and compare it under the same lock.
                    let (prior, mut updated_at) = match stored {
                        Some(row) => (Some(row.value), row.updated_at),
                        None => {
                            let row = sqlx::query!(
                                r#"INSERT INTO service.user_preferences AS p (user_id, key, value)
                                   VALUES ($1, $2, $3)
                                   ON CONFLICT (user_id, key) DO UPDATE SET value = p.value
                                   RETURNING old.value AS "prior?", updated_at"#,
                                user,
                                key.name(),
                                json,
                            )
                            .fetch_one(tx.conn())
                            .await?;
                            (row.prior, row.updated_at)
                        }
                    };
                    let before = prior.map(|stored| read_row(user, key, stored));
                    if let Some(previous) = &before {
                        if previous.as_ref() == Some(value) {
                            return Ok(Audited::unchanged((
                                Preference {
                                    value: value.clone(),
                                    updated_at: Some(updated_at),
                                    is_default: false,
                                },
                                false,
                            )));
                        }
                        updated_at = sqlx::query_scalar!(
                            "UPDATE service.user_preferences SET value = $3, updated_at = now()
                             WHERE user_id = $1 AND key = $2 RETURNING updated_at",
                            user,
                            key.name(),
                            json,
                        )
                        .fetch_one(tx.conn())
                        .await?;
                    }
                    let target = Target::user_preference(user, key.name());
                    let after = Stored::Value { value };
                    let change = match &before {
                        None => Change::added(target, &after)?,
                        Some(Some(before)) => {
                            Change::updated(target, &Stored::Value { value: before }, &after)?
                        }
                        Some(None) => Change::updated(
                            target,
                            &Stored::Unreadable { unreadable: true },
                            &after,
                        )?,
                    };
                    Ok(Audited::changed(
                        (
                            Preference {
                                value: value.clone(),
                                updated_at: Some(updated_at),
                                is_default: false,
                            },
                            true,
                        ),
                        change,
                    ))
                })
            })
            .await
    }
}

impl Service {
    /// Forgets the caller's value for a key, so its default applies again, and returns the default. It
    /// needs no grant. A key with nothing stored changes nothing and has no row.
    pub async fn reset_preference(
        &self,
        actor: &Actor,
        key: PreferenceKey,
    ) -> Result<Preference, ServiceError> {
        let (user, _) = as_user(actor, "reset_preference")?;
        let user = user.0;
        self.gate
            .write_own(actor, "reset_preference", &|tx| {
                Box::pin(async move {
                    let removed = sqlx::query_scalar!(
                        "DELETE FROM service.user_preferences WHERE user_id = $1 AND key = $2
                         RETURNING value",
                        user,
                        key.name(),
                    )
                    .fetch_optional(tx.conn())
                    .await?;
                    let Some(removed) = removed else {
                        return Ok(Audited::unchanged(Preference::default_for(key)));
                    };
                    let target = Target::user_preference(user, key.name());
                    let change = match read_row(user, key, removed) {
                        Some(value) => Change::removed(target, &Stored::Value { value: &value })?,
                        None => Change::removed(target, &Stored::Unreadable { unreadable: true })?,
                    };
                    Ok(Audited::changed(Preference::default_for(key), change))
                })
            })
            .await
    }
}
