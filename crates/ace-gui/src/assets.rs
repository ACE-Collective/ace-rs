//! The files a page loads, embedded in the binary with `include_bytes!`, so the binary serves them
//! wherever it runs and reads nothing from disk (PLAN.md 0.7, ace3 #920).
//!
//! An asset's URL carries the first 16 hex digits of its SHA-256, as `/static/ace.<hash>.css`, so a
//! browser may keep it for a year (`immutable`): a new build with a changed file has a new URL. Any other
//! name under `/static/` is 404, an old hash included, since this binary has only its own bytes. ace3
//! appends a hash as a query string to files it serves from disk; here the hash is in the path.

use std::sync::LazyLock;

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

/// One embedded file.
#[derive(Debug)]
pub struct Asset {
    /// Its name with the hash, as its URL has it.
    pub name: String,
    pub bytes: &'static [u8],
    pub content_type: &'static str,
}

impl Asset {
    fn new(stem: &str, extension: &str, bytes: &'static [u8], content_type: &'static str) -> Self {
        let hash = hex::encode(Sha256::digest(bytes));
        Asset {
            name: format!("{stem}.{}.{extension}", &hash[..16]),
            bytes,
            content_type,
        }
    }

    /// A workspace's embedded stylesheet.
    pub fn stylesheet(stem: &str, bytes: &'static [u8]) -> Self {
        Asset::new(stem, "css", bytes, "text/css; charset=utf-8")
    }

    /// The path a page links to.
    pub fn url(&self) -> String {
        format!("/static/{}", self.name)
    }
}

/// Datastar, from `vendor/datastar` (`vendor/README.md`), unchanged.
pub(crate) static DATASTAR: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "datastar-1.0.4",
        "js",
        include_bytes!("../../../vendor/datastar/datastar-1.0.4.js"),
        "text/javascript; charset=utf-8",
    )
});

/// vis.js, from `vendor/vis` (`vendor/README.md`), unchanged, for the relationship graph (5.13). Only
/// the graph's page loads it.
pub(crate) static VIS: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "vis-4.1.0",
        "js",
        include_bytes!("../../../vendor/vis/vis-4.1.0.js"),
        "text/javascript; charset=utf-8",
    )
});

/// The graph page's own script, which fetches the graph and draws it with vis.
pub(crate) static GRAPH_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "graph",
        "js",
        include_bytes!("../static/graph.js"),
        "text/javascript; charset=utf-8",
    )
});

/// The alert list's own script, which ticks a range of alerts (`crate::list`'s *Selection*). Only the
/// list's page loads it.
pub(crate) static SELECT_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "select",
        "js",
        include_bytes!("../static/select.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static WORKSPACE_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "workspace",
        "js",
        include_bytes!("../static/workspace.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static PULSE_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "pulse",
        "js",
        include_bytes!("../static/pulse.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static CONSOLE_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "console",
        "js",
        include_bytes!("../static/console.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static CASEFILE_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "casefile",
        "js",
        include_bytes!("../static/casefile.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static WORKBENCH_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "workbench",
        "js",
        include_bytes!("../static/workbench.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static REVIEW_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "review",
        "js",
        include_bytes!("../static/review.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static PREVIEW_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "preview",
        "js",
        include_bytes!("../static/preview.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static DISPOSITION_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    Asset::new(
        "disposition",
        "js",
        include_bytes!("../static/disposition.js"),
        "text/javascript; charset=utf-8",
    )
});

pub(crate) static BASE_STYLE: LazyLock<Asset> =
    LazyLock::new(|| Asset::stylesheet("base", include_bytes!("../static/base.css")));

/// The Data Health and Telemetry pages' (`crate::data_health`) stylesheet and scripts; only they
/// load them.
pub(crate) static DATA_HEALTH_STYLE: LazyLock<Asset> =
    LazyLock::new(|| Asset::stylesheet("data_health", include_bytes!("../static/data_health.css")));

fn script(stem: &str, bytes: &'static [u8]) -> Asset {
    Asset::new(stem, "js", bytes, "text/javascript; charset=utf-8")
}

pub(crate) static DH_COMMON_SCRIPT: LazyLock<Asset> =
    LazyLock::new(|| script("dh_common", include_bytes!("../static/dh_common.js")));

pub(crate) static DH_CHARTS_SCRIPT: LazyLock<Asset> =
    LazyLock::new(|| script("dh_charts", include_bytes!("../static/dh_charts.js")));

pub(crate) static DATA_HEALTH_SCRIPT: LazyLock<Asset> =
    LazyLock::new(|| script("data_health", include_bytes!("../static/data_health.js")));

pub(crate) static SORT_FILTER_TABLE_SCRIPT: LazyLock<Asset> = LazyLock::new(|| {
    script(
        "sort_filter_table",
        include_bytes!("../static/sort_filter_table.js"),
    )
});

pub(crate) static TELEMETRY_SCRIPT: LazyLock<Asset> =
    LazyLock::new(|| script("telemetry", include_bytes!("../static/telemetry.js")));

/// Classic and shared pages.
pub(crate) static STYLESHEET: LazyLock<Asset> =
    LazyLock::new(|| Asset::stylesheet("ace", include_bytes!("../static/ace.css")));

/// The asset whose hashed name this is.
pub fn asset_named(name: &str) -> Option<&'static Asset> {
    [
        &*DATASTAR,
        &*BASE_STYLE,
        &*STYLESHEET,
        &*VIS,
        &*GRAPH_SCRIPT,
        &*SELECT_SCRIPT,
        &*PREVIEW_SCRIPT,
        &*REVIEW_SCRIPT,
        &*DISPOSITION_SCRIPT,
        &*WORKSPACE_SCRIPT,
        &*PULSE_SCRIPT,
        &*WORKBENCH_SCRIPT,
        &*CASEFILE_SCRIPT,
        &*CONSOLE_SCRIPT,
        &*DATA_HEALTH_STYLE,
        &*DH_COMMON_SCRIPT,
        &*DH_CHARTS_SCRIPT,
        &*DATA_HEALTH_SCRIPT,
        &*SORT_FILTER_TABLE_SCRIPT,
        &*TELEMETRY_SCRIPT,
    ]
    .into_iter()
    .find(|asset| asset.name == name)
}

/// `GET /static/{name}`.
pub(crate) async fn serve(State(gui): State<crate::Gui>, Path(name): Path<String>) -> Response {
    let Some(asset) = asset_named(&name).or_else(|| {
        gui.workspaces
            .enabled
            .iter()
            .filter_map(|entry| entry.stylesheet.map(|css| &**css))
            .find(|css| css.name == name)
    }) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = asset.bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(asset.content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    response
}
