//! Who is looking at a page, and the answers every page shares.
//!
//! A page authenticates its request with `Service::authenticate_request`, as the API does (5.4), so a
//! session's request that could change something has passed `RequestParts::same_origin` before a handler
//! sees it. The GUI looks only at the session cookie: a request's `Authorization` header is left out, so
//! an API key opens no page. Keys are for the API.
//!
//! `Viewer` is anyone, signed in or not; `SignedIn` sends a visitor who isn't to `/login`, coming back
//! afterwards, and builds the page's layout. `SignedInActor` does the same authentication without
//! building the layout, for fragments, event streams, downloads, and redirect-only posts. A Datastar
//! request (`Datastar-Request: true`) gets 401 instead, as ace3's `reject_unauthenticated_datastar`
//! does, so the page doesn't morph the login form into itself. `ScriptActor` is for the JSON routes a
//! page's own script calls, which answer 401 as JSON.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ace_service::{Actor, PermissionName, RequestParts, ServiceError, Theme};
use askama::Template;
use axum::Json;
use axum::extract::{ConnectInfo, FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};

use crate::Gui;
use crate::headers::Nonce;
use crate::templates::{ErrorPage, Layout};

/// Runs the request with its peer's address as its audit rows' `src_ip`. As in `ace-api`, the TCP peer,
/// and no proxy header is trusted.
pub(crate) async fn with_source(request: Request, next: Next) -> Response {
    let ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip());
    ace_service::with_source_ip(ip, next.run(request)).await
}

/// The request as the service judges it, with the session cookie and no `Authorization`.
pub(crate) fn request_parts<'a>(parts: &'a Parts, gui: &Gui) -> RequestParts<'a> {
    let header = |name: header::HeaderName| {
        parts
            .headers
            .get(name)
            .map(|value| value.to_str().unwrap_or(""))
    };
    RequestParts {
        transport: gui.transport,
        method: parts.method.as_str(),
        authorization: None,
        cookie: header(header::COOKIE),
        sec_fetch_site: header(header::HeaderName::from_static("sec-fetch-site")),
        origin: header(header::ORIGIN),
        host: header(header::HOST),
    }
}

pub(crate) fn nonce(parts: &Parts) -> String {
    parts
        .extensions
        .get::<Nonce>()
        .map(|nonce| nonce.0.clone())
        .expect("headers::secure gives every request a nonce")
}

/// A page's layout for this viewer: their theme, or the default if it can't be read, so a page still
/// draws when the database is failing, as ace3's does.
pub(crate) async fn layout_for(gui: &Gui, actor: Option<&Actor>, parts: &Parts) -> Layout {
    let nonce = nonce(parts);
    let path = parts.uri.path();
    let Some(actor) = actor else {
        return Layout::new(&nonce, Theme::default(), None, path);
    };
    let theme = gui.service.theme(actor).await.unwrap_or_else(|error| {
        tracing::warn!(%actor, "reading the theme failed, so the page has the default: {error}");
        Theme::default()
    });
    let username = match actor {
        Actor::User { name, .. } => Some(name.clone()),
        Actor::ApiKey { .. } | Actor::Internal { .. } => None,
    };
    let mut layout = Layout::new(&nonce, theme, username, path);
    let query = crate::list::pairs(parts.uri.query().unwrap_or_default().as_bytes());
    gui.workspace_for(actor, crate::list::one(&query, "workspace"), &mut layout)
        .await;
    layout.posted = parts.method != axum::http::Method::GET;
    layout.admin = gui
        .service
        .allowed(actor, &ace_service::ADMIN_READ)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking admin:read failed, so the page has no admin link: {error}");
            false
        });
    layout.signatures = gui
        .service
        .allowed(actor, &ace_service::SIGNATURE_READ)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking signature:read failed, so the page has no signatures link: {error}");
            false
        });
    layout.svs = gui
        .service
        .allowed(actor, &ace_service::SVS_RUN_READ)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking svs:run_read failed, so the page has no SVS link: {error}");
            false
        });
    if layout.svs {
        layout.svs_attention = svs_attention(gui, actor).await;
    }
    layout.analyze = gui
        .service
        .allowed(actor, &ace_service::ALERT_CREATE)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking alert:create failed, so the page has no analyze link: {error}");
            false
        });
    layout.events = gui
        .service
        .allowed(actor, &ace_service::EVENT_READ)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking event:read failed, so the page has no events link: {error}");
            false
        });
    layout.remediations = gui
        .service
        .allowed(actor, &ace_service::REMEDIATION_READ)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking remediation:read failed, so the page has no remediations link: {error}");
            false
        });
    layout.file_collections = gui
        .service
        .allowed(actor, &ace_service::FILE_COLLECTION_READ)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking file_collection:read failed, so the page has no file collections link: {error}");
            false
        });
    layout
}

/// How old the navigation's count of runs that need attention may be before a page reads it again.
pub(crate) const SVS_ATTENTION_FRESH: Duration = Duration::from_secs(15);

/// The count beside the navigation's SVS link, kept for a short while: every page of everyone who
/// holds `svs:run_read` shows it, it is the same for each of them, and reading it looks at every run
/// that could need attention. So a process reads it at most once in `fresh`, however many pages it
/// draws. ace3's page asks its API for the count once per page, from a script.
#[derive(Debug)]
pub(crate) struct NavCount {
    fresh: Duration,
    read: Mutex<Option<(Instant, i64)>>,
}

impl NavCount {
    pub(crate) fn new(fresh: Duration) -> Self {
        NavCount {
            fresh,
            read: Mutex::new(None),
        }
    }

    fn get(&self) -> Option<i64> {
        let read = self.read.lock().unwrap_or_else(|e| e.into_inner());
        read.filter(|(at, _)| at.elapsed() < self.fresh)
            .map(|(_, count)| count)
    }

    fn set(&self, count: i64) {
        *self.read.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), count));
    }
}

/// What the navigation shows beside the SVS link for a viewer who holds `svs:run_read`: how many test
/// runs need attention, `99+` past the service's cap, and nothing when no run does or the count can't
/// be read, as ace3's `svs_nav.js` shows nothing then.
async fn svs_attention(gui: &Gui, actor: &Actor) -> Option<String> {
    let count = match gui.svs_attention.get() {
        Some(count) => count,
        None => match gui.service.svs_needs_attention(actor).await {
            Ok(count) => {
                gui.svs_attention.set(count);
                count
            }
            Err(error) => {
                tracing::warn!(%actor, "counting the svs runs that need attention failed, so the page has no count: {error}");
                return None;
            }
        },
    };
    match count {
        0 => None,
        count if count > ace_service::SVS_NEEDS_ATTENTION_CAP => {
            Some(format!("{}+", ace_service::SVS_NEEDS_ATTENTION_CAP))
        }
        count => Some(count.to_string()),
    }
}

/// Authenticates the request's session cookie, returning `None` when no live session is present.
async fn authenticate(parts: &Parts, gui: &Gui) -> Result<Option<Actor>, Failure> {
    match gui
        .service
        .authenticate_request(&request_parts(parts, gui))
        .await
    {
        Ok(actor) => Ok(Some(actor)),
        Err(ServiceError::NotAuthenticated) => Ok(None),
        Err(error) => Err(Failure::from_service(error, parts)),
    }
}

/// Anyone, signed in or not: the page's layout for whoever is visiting.
pub(crate) struct Viewer {
    pub(crate) layout: Layout,
}

impl FromRequestParts<Gui> for Viewer {
    type Rejection = Failure;

    async fn from_request_parts(parts: &mut Parts, gui: &Gui) -> Result<Self, Failure> {
        let actor = authenticate(parts, gui).await?;
        let layout = layout_for(gui, actor.as_ref(), parts).await;
        Ok(Viewer { layout })
    }
}

/// A signed-in user, without the page's layout.
///
/// Use for fragment and polling endpoints, SSE streams, downloads, and redirect-only posts so they
/// skip `layout_for`'s queries before shedding load or redirecting. A handler that draws a full
/// page only on an uncommon branch can call [`SignedInActor::layout`] or
/// [`SignedInActor::into_signed_in`] on that branch.
pub(crate) struct SignedInActor {
    pub(crate) actor: Actor,
}

impl SignedInActor {
    /// Builds the page's layout for this actor.
    pub(crate) async fn layout(&self, gui: &Gui, parts: &Parts) -> Layout {
        layout_for(gui, Some(&self.actor), parts).await
    }

    /// Promotes this actor to a [`SignedIn`] with its layout.
    pub(crate) async fn into_signed_in(self, gui: &Gui, parts: &Parts) -> SignedIn {
        let layout = self.layout(gui, parts).await;
        SignedIn {
            actor: self.actor,
            layout,
        }
    }
}

impl FromRequestParts<Gui> for SignedInActor {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, gui: &Gui) -> Result<Self, Response> {
        match authenticate(parts, gui)
            .await
            .map_err(IntoResponse::into_response)?
        {
            Some(actor) => Ok(SignedInActor { actor }),
            None => Err(sign_in(parts)),
        }
    }
}

/// A signed-in user on a JSON route that a page's own script calls: signed out is 401 and a refusal
/// `{"error": ...}`, never a redirect to the login, which a `fetch` would follow to an HTML page.
pub(crate) struct ScriptActor {
    pub(crate) actor: Actor,
}

impl FromRequestParts<Gui> for ScriptActor {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, gui: &Gui) -> Result<Self, Response> {
        match authenticate(parts, gui).await {
            Ok(Some(actor)) => Ok(ScriptActor { actor }),
            Ok(None) => Err(script_refusal(&Failure::new(
                StatusCode::UNAUTHORIZED,
                "not authenticated",
                parts,
            ))),
            Err(failure) => Err(script_refusal(&failure)),
        }
    }
}

/// A refusal as a script reads it: the failure's status and `{"error": ...}`.
pub(crate) fn script_refusal(failure: &Failure) -> Response {
    (
        failure.status(),
        Json(serde_json::json!({"error": failure.message()})),
    )
        .into_response()
}

/// A signed-in user, with the page's layout.
pub(crate) struct SignedIn {
    pub(crate) actor: Actor,
    pub(crate) layout: Layout,
}

impl FromRequestParts<Gui> for SignedIn {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, gui: &Gui) -> Result<Self, Response> {
        let viewer = SignedInActor::from_request_parts(parts, gui).await?;
        Ok(viewer.into_signed_in(gui, parts).await)
    }
}

/// Where a visitor who isn't signed in goes: `/login`, coming back to this page if it's one to come
/// back to, or 401 for Datastar.
fn sign_in(parts: &Parts) -> Response {
    if parts.headers.contains_key("datastar-request") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let back = parts
        .uri
        .path_and_query()
        .map(|path| path.as_str())
        .filter(|_| parts.method == axum::http::Method::GET)
        .and_then(local_path);
    login_url(back).into_response()
}

/// A redirect to `/login`, with where to go after.
pub(crate) fn login_url(next: Option<&str>) -> Redirect {
    match next.filter(|next| *next != "/") {
        Some(next) => Redirect::to(&format!(
            "/login?{}",
            serde_urlencoded::to_string([("next", next)]).expect("a string encodes")
        )),
        None => Redirect::to("/login"),
    }
}

/// A path on this site to send a browser to, or None for anything else: a URL with a scheme or a host,
/// `//host` and `/\host`, which browsers read as another host, and anything with a control character or
/// that isn't ASCII, which can't be a `Location` as it is. ace3 checks the host; this takes only a path.
pub(crate) fn local_path(next: &str) -> Option<&str> {
    let mut bytes = next.bytes();
    let safe = next.len() <= 2048
        && bytes.next() == Some(b'/')
        && !matches!(bytes.next(), Some(b'/' | b'\\'))
        && next.bytes().all(|byte| byte.is_ascii_graphic())
        && !next.contains('\\');
    safe.then_some(next)
}

/// Refuses `actor` without `permission` before a page reads anything: a 403 that says `refusal`, with the
/// refusal logged by the service as the gate logs its own. `action` names what was refused.
pub(crate) async fn require(
    gui: &Gui,
    actor: &Actor,
    permission: &PermissionName,
    action: &'static str,
    refusal: &str,
    parts: &Parts,
) -> Result<(), Failure> {
    match gui.service.require(actor, permission, action).await {
        Ok(()) => Ok(()),
        Err(ServiceError::PermissionDenied { .. }) => {
            Err(Failure::new(StatusCode::FORBIDDEN, refusal, parts))
        }
        Err(error) => Err(Failure::from_service(error, parts)),
    }
}

/// Whether `actor` holds a permission, for what a page offers; false when that can't be read,
/// so the page still draws. A page that refuses without it uses `require`, which logs the refusal.
pub(crate) async fn holds(gui: &Gui, actor: &Actor, permission: &PermissionName) -> bool {
    gui.service
        .allowed(actor, permission)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "checking {permission} failed: {error}");
            false
        })
}

/// A page, as HTML, or a 500 if it can't be drawn.
pub(crate) fn render(page: &impl Template) -> Response {
    rendered(page.render())
}

pub(crate) fn rendered(result: askama::Result<String>) -> Response {
    match result {
        Ok(html) => Html(html).into_response(),
        Err(error) => {
            tracing::error!(
                error = &error as &dyn std::error::Error,
                "a page couldn't be drawn"
            );
            (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
        }
    }
}

/// A refusal or a failure, as a page in the default theme.
#[derive(Debug)]
pub(crate) struct Failure {
    status: StatusCode,
    message: String,
    nonce: String,
}

impl Failure {
    pub(crate) fn new(status: StatusCode, message: impl Into<String>, parts: &Parts) -> Self {
        Failure {
            status,
            message: message.into(),
            nonce: nonce(parts),
        }
    }

    /// A service error as a page, with the API's statuses for a refusal (`ace-api`'s `error`). A failure that isn't the
    /// viewer's says only "internal error", with the detail in the log.
    pub(crate) fn from_service(error: ServiceError, parts: &Parts) -> Self {
        let status = match &error {
            ServiceError::NotAuthenticated => StatusCode::UNAUTHORIZED,
            ServiceError::CrossSiteRequest
            | ServiceError::Forbidden(_)
            | ServiceError::PermissionDenied { .. } => StatusCode::FORBIDDEN,
            ServiceError::InvalidRequest(_)
            | ServiceError::FilterRefused(_)
            | ServiceError::WeakPassword
            | ServiceError::InvalidKeyName
            | ServiceError::CantDisableYourself
            | ServiceError::CantDropYourOwnUserWrite => StatusCode::BAD_REQUEST,
            ServiceError::NotFound(_) | ServiceError::NoUser(_) => StatusCode::NOT_FOUND,
            ServiceError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            ServiceError::StaleWrite(_) => StatusCode::PRECONDITION_FAILED,
            ServiceError::UsernameTaken
            | ServiceError::GroupNameTaken
            | ServiceError::FilterNameTaken(_)
            | ServiceError::Conflict(_)
            | ServiceError::AlertOwned { .. }
            | ServiceError::UsersExist => StatusCode::CONFLICT,
            ServiceError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            _ => {
                tracing::error!(
                    method = %parts.method,
                    path = %parts.uri.path(),
                    error = &error as &dyn std::error::Error,
                    "a page failed",
                );
                return Failure::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error", parts);
            }
        };
        Failure::new(status, error.to_string(), parts)
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let page = ErrorPage {
            layout: Layout::signed_out(&self.nonce),
            status: self.status.as_u16(),
            message: self.message,
        };
        let mut response = render(&page);
        *response.status_mut() = self.status;
        response
    }
}

/// A 303 to a path, with headers to add, such as a cookie.
pub(crate) fn see_other(location: &str, set_cookie: Option<String>) -> Response {
    let mut response = Redirect::to(location).into_response();
    if let Some(cookie) = set_cookie {
        response.headers_mut().insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&cookie).expect("a cookie is a header value"),
        );
    }
    response
}
