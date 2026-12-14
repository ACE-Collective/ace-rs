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
    pub(crate) comparison: Option<crate::recognition::Comparison>,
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

const WORKBENCH: Workspace = Workspace {
    id: "workbench",
    name: "Workbench",
    version: 3,
    stylesheet: Some(&WORKBENCH_STYLE),
    queue: Some(Queue {
        selection: true,
        page: |page| {
            Workbench {
                layout: &page.layout,
                view: &page.view,
                list: &page.list,
            }
            .render()
        },
        refresh: |fragment| {
            WorkbenchList {
                list: &fragment.list,
            }
            .render()
        },
    }),
    preview: Some(CLASSIC_PREVIEW),
    investigation: Some(Investigation::CLASSIC),
};

pub(crate) const CONSOLE: &str = "console";
pub(crate) const CASEFILE: &str = "casefile";
pub(crate) const TRIAGE: &str = "triage";
pub(crate) const RECOGNITION: &str = "recognition";

/// Register additional workspaces here. Classic is always available.
pub const REGISTERED: &[Workspace] = &[
    WORKBENCH,
    crate::pulse::WORKSPACE,
    Workspace {
        id: CONSOLE,
        name: "Console",
        version: 1,
        stylesheet: Some(&CONSOLE_STYLE),
        queue: Some(Queue {
            refresh: |fragment| {
                ConsoleList {
                    list: &fragment.list,
                }
                .render()
            },
            ..WORKBENCH.queue.unwrap()
        }),
        ..WORKBENCH
    },
    Workspace {
        id: CASEFILE,
        name: "Casefile",
        version: 1,
        stylesheet: Some(&CASEFILE_STYLE),
        queue: Some(Queue {
            refresh: Template::render,
            ..WORKBENCH.queue.unwrap()
        }),
        ..WORKBENCH
    },
    Workspace {
        id: TRIAGE,
        name: "Triage",
        version: 1,
        stylesheet: Some(&TRIAGE_STYLE),
        ..WORKBENCH
    },
    Workspace {
        id: RECOGNITION,
        name: "Recognition",
        version: 2,
        stylesheet: Some(&RECOGNITION_STYLE),
        investigation: None,
        queue: Some(Queue {
            selection: false,
            ..WORKBENCH.queue.unwrap()
        }),
        ..WORKBENCH
    },
];

static CONSOLE_STYLE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::stylesheet(
        "console",
        concat!(
            include_str!("../static/trial.css"),
            include_str!("../static/workbench.css"),
            include_str!("../static/console.css")
        )
        .as_bytes(),
    )
});

static CASEFILE_STYLE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::stylesheet(
        "casefile",
        concat!(
            include_str!("../static/trial.css"),
            include_str!("../static/casefile.css")
        )
        .as_bytes(),
    )
});

static TRIAGE_STYLE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::stylesheet(
        "triage",
        concat!(
            include_str!("../static/trial.css"),
            include_str!("../static/triage.css")
        )
        .as_bytes(),
    )
});

static WORKBENCH_STYLE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::stylesheet(
        "workbench",
        concat!(
            include_str!("../static/trial.css"),
            include_str!("../static/workbench.css")
        )
        .as_bytes(),
    )
});

static RECOGNITION_STYLE: LazyLock<Asset> = LazyLock::new(|| {
    Asset::stylesheet(
        "recognition",
        concat!(
            include_str!("../static/trial.css"),
            include_str!("../static/recognition.css")
        )
        .as_bytes(),
    )
});

#[derive(Template)]
#[template(path = "workbench.html")]
struct Workbench<'a> {
    layout: &'a crate::templates::Layout,
    view: &'a crate::list::ListView,
    list: &'a crate::list::AlertList,
}

#[derive(Template)]
#[template(path = "workbench_list.html")]
struct WorkbenchList<'a> {
    list: &'a crate::list::AlertList,
}

#[derive(Template)]
#[template(path = "console_list.html")]
struct ConsoleList<'a> {
    list: &'a crate::list::AlertList,
}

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
    pub fallback: bool,
    stage: WorkspaceStage,
}

impl Selection {
    pub fn experiment(&self) -> Option<&'static str> {
        (self.stage == WorkspaceStage::Experimental).then_some(self.workspace.id)
    }
}

impl Workspaces {
    /// A posted form can select a different workspace from the saved one.
    /// Use the menu already checked for this request.
    pub(crate) fn apply_menu(
        &self,
        actor: &Actor,
        requested: Option<&str>,
        layout: &mut crate::templates::Layout,
    ) {
        let selected = requested.and_then(|id| layout.choices.iter().copied().find(|w| w.id == id));
        let choice = self.resolve(actor, requested, selected);
        layout.workspace = choice.workspace;
        layout.workspace_fallback = choice.fallback;
        layout.workspace_deprecated = choice.stage == WorkspaceStage::Deprecated;
    }

    fn resolve(
        &self,
        actor: &Actor,
        requested: Option<&str>,
        selected: Option<&'static Workspace>,
    ) -> Selection {
        let workspace = selected.unwrap_or(self.default);
        let fallback = requested.is_some_and(|id| id != workspace.id);
        if fallback {
            tracing::info!(%actor, workspace = workspace.id, "using the stable GUI workspace because the requested layout is unavailable");
        }
        let stage = self
            .trials
            .iter()
            .find(|(id, _)| *id == workspace.id)
            .map_or(WorkspaceStage::Stable, |(_, trial)| trial.stage);
        Selection {
            workspace,
            fallback,
            stage,
        }
    }
}

impl crate::Gui {
    async fn saved_workspace(&self, actor: &Actor) -> Option<String> {
        match self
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
        }
    }

    /// With only Classic, a fragment without a workspace ID can render without
    /// waiting on preferences. Full pages still need to flag stale saved IDs.
    pub(crate) async fn workspace_update(
        &self,
        actor: &Actor,
        query: &[(String, String)],
    ) -> Selection {
        let saved;
        let requested = match crate::list::one(query, "workspace") {
            Some(id) => Some(id),
            None if self.workspaces.enabled.len() == 1 => Some(CLASSIC.id),
            None => {
                saved = self.saved_workspace(actor).await;
                saved.as_deref()
            }
        };
        let selected = match requested {
            Some(id) if self.service.workspace_stage(actor, id).await.is_some() => {
                self.workspaces.find(id)
            }
            _ => None,
        };
        self.workspaces.resolve(actor, requested, selected)
    }

    /// An explicit ID pins the tab through preference changes elsewhere.
    pub(crate) async fn workspace_for(
        &self,
        actor: &Actor,
        requested: Option<&str>,
        layout: &mut crate::templates::Layout,
    ) {
        let allowed = self.service.workspace_choices(actor).await;
        layout.choices = self
            .workspaces
            .enabled
            .iter()
            .copied()
            .filter(|w| allowed.contains_key(w.id))
            .collect();
        let saved;
        let requested = if requested.is_none() {
            saved = self.saved_workspace(actor).await;
            saved.as_deref()
        } else {
            requested
        };
        self.workspaces.apply_menu(actor, requested, layout);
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
