//! Each entry pairs a page with its Datastar updates. Only the renderer sees a workspace
//! choice. The handlers still authenticate the request and read through the service.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use ace_sdk::overlay::{WorkspaceStage, WorkspaceTrial, Workspaces as Settings};
use ace_service::{Actor, PreferenceKey, PreferenceValue};
use askama::Template;
use axum::extract::{OriginalUri, State};
use axum::http::{StatusCode, header};
use axum::response::Response;

use crate::Asset;
use crate::alert::{AlertPage, AlertTreeFragment, AlertWorkFragment, OwnerNoticeFragment};
use crate::list::{AlertListFragment, ListPage};

pub type Render<T> = fn(&T) -> askama::Result<String>;

#[derive(Debug, Clone, Copy)]
pub struct Queue {
    /// The queue implements Classic's alert checkboxes and ace-select event.
    pub selection: bool,
    pub page: Render<ListPage>,
    pub refresh: Render<AlertListFragment>,
}

#[derive(Debug, Clone, Copy)]
pub struct Investigation {
    pub page: Render<AlertPage>,
    pub tree: Render<AlertTreeFragment>,
    pub work: Render<AlertWorkFragment>,
    pub owner: Render<OwnerNoticeFragment>,
}

/// A bounded snapshot of the selected alert, independent of the queue refresh.
#[derive(Template)]
#[template(path = "preview.html")]
pub struct Preview<'a> {
    pub alert: &'a ace_service::alert_preview::AlertPreview,
}

pub type PreviewRenderer = fn(&Preview<'_>) -> askama::Result<String>;

/// A missing screen uses Classic, including its styles and presentation version.
#[derive(Debug)]
pub struct Workspace {
    pub id: &'static str,
    pub name: &'static str,
    pub version: u32,
    pub stylesheet: Option<&'static LazyLock<Asset>>,
    pub queue: Option<Queue>,
    pub preview: Option<PreviewRenderer>,
    pub investigation: Option<Investigation>,
}

const CLASSIC_PREVIEW: PreviewRenderer = |preview| preview.render();

const CLASSIC_QUEUE: Queue = Queue {
    selection: true,
    page: Template::render,
    refresh: Template::render,
};

impl Investigation {
    pub const CLASSIC: Self = Self {
        page: Template::render,
        tree: Template::render,
        work: Template::render,
        owner: Template::render,
    };
}

pub static CLASSIC: Workspace = Workspace {
    id: "classic",
    name: "Classic",
    version: 1,
    stylesheet: None,
    queue: Some(CLASSIC_QUEUE),
    preview: Some(CLASSIC_PREVIEW),
    investigation: Some(Investigation::CLASSIC),
};

/// Register additional workspaces here. Classic is always available.
pub const REGISTERED: &[Workspace] = &[];

/// The overlay can enable a trial without making it everyone's default.
#[derive(Debug, Clone)]
pub struct Workspaces {
    pub default: &'static Workspace,
    pub enabled: Arc<[&'static Workspace]>,
    trials: Arc<[(&'static str, WorkspaceTrial)]>,
}

impl Workspaces {
    pub fn configure(&self, service: ace_service::Service) -> ace_service::Service {
        service.with_workspace_trials(self.trials.iter().cloned())
    }

    pub fn ids(&self) -> impl Iterator<Item = &'static str> {
        self.enabled.iter().map(|entry| entry.id)
    }

    pub(crate) fn find(&self, id: &str) -> Option<&'static Workspace> {
        self.enabled.iter().copied().find(|entry| entry.id == id)
    }
}

/// Handlers return to a neutral queue or alert URL. Keep an explicit preview
/// on the redirect alone so links on the resulting page stay shareable.
pub(crate) async fn keep_preview(
    State(choices): State<Workspaces>,
    OriginalUri(uri): OriginalUri,
    mut response: Response,
) -> Response {
    if response.status() == StatusCode::SEE_OTHER
        && let Some(query) = uri.query()
        && let Some(entry) = crate::list::one(&crate::list::pairs(query.as_bytes()), "workspace")
            .and_then(|id| choices.find(id))
        && let Some(location) = response.headers_mut().get_mut(header::LOCATION)
        && let Ok(target) = location.to_str()
        && let Some(updated) = preview_return(target, entry.id)
    {
        *location = updated;
    }
    response
}

fn preview_return(target: &str, id: &str) -> Option<axum::http::HeaderValue> {
    let (url, fragment) = target.split_at(target.find('#').unwrap_or(target.len()));
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    if path != "/" {
        let alert = path.strip_prefix("/alerts/")?;
        let id = match alert.split_once('/') {
            Some((id, suffix)) => {
                suffix.strip_prefix("results/")?.parse::<i64>().ok()?;
                id
            }
            None => alert,
        };
        id.parse::<uuid::Uuid>().ok()?;
    }
    if crate::list::one(&crate::list::pairs(query.as_bytes()), "workspace").is_some() {
        return None;
    }
    let join = if url.contains('?') { '&' } else { '?' };
    format!("{url}{join}workspace={id}{fragment}").parse().ok()
}

pub(crate) struct Selection {
    pub workspace: &'static Workspace,
    choices: Arc<[&'static Workspace]>,
    pub fallback: bool,
    stage: WorkspaceStage,
}

impl Selection {
    pub fn experiment(&self) -> Option<&'static str> {
        (self.stage == WorkspaceStage::Experimental).then_some(self.workspace.id)
    }

    pub fn apply(self, layout: &mut crate::templates::Layout) {
        layout.workspace = self.workspace;
        layout.choices = self.choices;
        layout.workspace_fallback = self.fallback;
        layout.workspace_deprecated = self.stage == WorkspaceStage::Deprecated;
    }
}

impl crate::Gui {
    /// With only Classic, a fragment without a workspace ID can render without
    /// waiting on preferences. Full pages still need to flag stale saved IDs.
    pub(crate) async fn workspace_update(
        &self,
        actor: &Actor,
        query: &[(String, String)],
    ) -> Selection {
        let requested = crate::list::one(query, "workspace")
            .or_else(|| (self.workspaces.enabled.len() == 1).then_some(CLASSIC.id));
        self.workspace_for(actor, requested).await
    }

    /// An explicit ID pins the tab through preference changes elsewhere. A stale
    /// ID always selects a stable layout, even if the saved preference is a trial.
    pub(crate) async fn workspace_for(&self, actor: &Actor, requested: Option<&str>) -> Selection {
        let allowed = self.service.workspace_choices(actor).await;
        let saved;
        let requested = if let Some(id) = requested {
            Some(id)
        } else {
            saved = match self
                .service
                .preference(actor, PreferenceKey::Workspace)
                .await
            {
                Ok(pref) => match pref.value {
                    PreferenceValue::Workspace(pref) => pref.id,
                    _ => None,
                },
                Err(error) => {
                    tracing::warn!(%actor, error = &error as &dyn std::error::Error,
                        "could not read the workspace preference, using the configured default");
                    None
                }
            };
            saved.as_deref()
        };
        let entries = &self.workspaces;
        let choices: Arc<[_]> = entries
            .enabled
            .iter()
            .copied()
            .filter(|w| allowed.contains_key(w.id))
            .collect();
        let workspace = requested
            .and_then(|id| choices.iter().copied().find(|entry| entry.id == id))
            .unwrap_or(entries.default);
        let fallback = requested.is_some_and(|id| id != workspace.id);
        if fallback {
            tracing::info!(%actor, workspace = workspace.id, "using the stable GUI workspace because the requested layout is unavailable");
        }
        Selection {
            workspace,
            choices,
            fallback,
            stage: allowed
                .get(workspace.id)
                .copied()
                .unwrap_or(WorkspaceStage::Stable),
        }
    }
}

impl Workspace {
    /// An overlay without trial entries makes only Classic available.
    pub fn select(default: &str, enabled: &[String], entries: &'static [Workspace]) -> Workspaces {
        Self::configured(
            &Settings {
                default: default.to_owned(),
                enabled: enabled.to_vec(),
                ..Default::default()
            },
            entries,
        )
    }

    /// Bind each policy to an enabled renderer. A stale trial entry cannot
    /// enable a disabled workspace or replace Classic.
    pub fn configured(settings: &Settings, entries: &'static [Workspace]) -> Workspaces {
        use WorkspaceStage::*;
        let default = settings.default.as_str();
        let mut selected = &CLASSIC;
        let mut available = vec![&CLASSIC];
        let mut trials = Vec::new();
        let mut seen = BTreeSet::new();
        for id in settings.enabled.iter().map(String::as_str).chain([default]) {
            if id == CLASSIC.id || !seen.insert(id) {
                continue;
            }
            let Some(entry) = entries.iter().find(|entry| entry.id == id) else {
                tracing::warn!(
                    workspace = id,
                    "unknown GUI workspace, using Classic for an unavailable default"
                );
                continue;
            };
            let trial = settings
                .trials
                .get(id)
                .filter(|_| settings.enabled.iter().any(|s| s == id));
            if id == default {
                if trial.is_some_and(|t| t.stage == Stable) {
                    selected = entry;
                } else {
                    tracing::warn!(
                        workspace = id,
                        "default GUI workspace is disabled or not stable, using Classic"
                    );
                }
            }
            if let Some(trial) = trial
                && trial.stage != Retired
            {
                available.push(entry);
                trials.push((entry.id, trial.clone()));
            }
        }
        Workspaces {
            default: selected,
            enabled: available.into(),
            trials: trials.into(),
        }
    }

    pub fn supports_selection(&self) -> bool {
        self.queue.unwrap_or(CLASSIC_QUEUE).selection
    }

    fn screen<T>(
        &'static self,
        screen: &'static str,
        renderer: Option<T>,
        classic: T,
    ) -> (&'static Self, T) {
        let (source, renderer) = match renderer {
            Some(renderer) => (self, renderer),
            None => (&CLASSIC, classic),
        };
        tracing::debug!(
            workspace = self.id,
            screen,
            renderer = source.id,
            version = source.version,
            "drawing GUI screen"
        );
        (source, renderer)
    }

    pub fn queue(&'static self) -> (&'static Self, Queue) {
        self.screen("queue", self.queue, CLASSIC_QUEUE)
    }

    pub fn preview(&'static self) -> (&'static Self, PreviewRenderer) {
        self.screen("preview", self.preview, CLASSIC_PREVIEW)
    }

    pub fn investigation(&'static self) -> (&'static Self, Investigation) {
        self.screen("investigation", self.investigation, Investigation::CLASSIC)
    }
}

impl Preview<'_> {
    fn status(&self) -> &'static str {
        crate::list::status(self.alert.analysis)
    }
}
