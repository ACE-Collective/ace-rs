//! Each entry pairs a page with its Datastar updates. Only the renderer sees a workspace
//! choice. The handlers still authenticate the request and read through the service.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use askama::Template;

use crate::Asset;
use crate::alert::{AlertPage, AlertTreeFragment, AlertWorkFragment, OwnerNoticeFragment};
use crate::list::{AlertListFragment, ListPage};

pub type Render<T> = fn(&T) -> askama::Result<String>;

#[derive(Debug, Clone, Copy)]
pub struct Queue {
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

/// The preview endpoint belongs to #184. It can pass the selected alert to this renderer
/// without making the queue read an analysis tree for every row.
#[derive(Template)]
#[template(path = "preview.html")]
pub struct Preview<'a> {
    pub alert: &'a ace_service::AlertSummary,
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

impl Workspace {
    /// Resolve the overlay once at startup. Repeated unknown IDs in either setting
    /// should produce a single warning.
    pub fn select(
        default: &str,
        enabled: &[String],
        entries: &'static [Workspace],
    ) -> &'static Self {
        let mut selected = &CLASSIC;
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
                        selected = entry;
                    } else {
                        tracing::warn!(
                            workspace = id,
                            "default GUI workspace is disabled, using Classic"
                        );
                    }
                }
                Some(_) => {}
            }
        }
        selected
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
