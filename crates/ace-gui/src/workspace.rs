//! Each entry pairs a page with its Datastar updates. Only the renderer sees a workspace
//! choice. The handlers still authenticate the request and read through the service.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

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
}

impl Workspaces {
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

impl crate::Gui {
    /// A refresh carries the active ID, so it skips the preference lookup.
    pub(crate) async fn workspace_for(
        &self,
        actor: &Actor,
        query: &[(String, String)],
    ) -> &'static Workspace {
        let choices = &self.workspaces;
        if choices.enabled.len() == 1 {
            return choices.default;
        }
        if let Some(entry) = crate::list::one(query, "workspace").and_then(|id| choices.find(id)) {
            return entry;
        }
        match self
            .service
            .preference(actor, PreferenceKey::Workspace)
            .await
        {
            Ok(saved) => {
                if let PreferenceValue::Workspace(pref) = saved.value
                    && let Some(entry) = pref.id.as_deref().and_then(|id| choices.find(id))
                {
                    return entry;
                }
            }
            Err(error) => tracing::warn!(
                %actor, error = &error as &dyn std::error::Error,
                "could not read the workspace preference, using the configured default"
            ),
        }
        choices.default
    }
}

impl Workspace {
    /// Resolve the overlay once at startup. Repeated unknown IDs in either setting
    /// should produce a single warning.
    pub fn select(default: &str, enabled: &[String], entries: &'static [Workspace]) -> Workspaces {
        let mut selected = &CLASSIC;
        let mut available = vec![&CLASSIC];
        let mut seen = BTreeSet::new();
        for id in enabled.iter().map(String::as_str).chain([default]) {
            if id == CLASSIC.id || !seen.insert(id) {
                continue;
            }
            match entries.iter().find(|entry| entry.id == id) {
                None => tracing::warn!(
                    workspace = id,
                    "unknown GUI workspace, using Classic for an unavailable default"
                ),
                Some(entry) if id == default => {
                    if enabled.iter().any(|s| s == id) {
                        available.push(entry);
                        selected = entry;
                    } else {
                        tracing::warn!(
                            workspace = id,
                            "default GUI workspace is disabled, using Classic"
                        );
                    }
                }
                Some(entry) => available.push(entry),
            }
        }
        Workspaces {
            default: selected,
            enabled: available.into(),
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
