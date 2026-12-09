//! Administration's Monitoring page (PLAN.md 7.12): what the monitoring checks last found and how the
//! scheduled tasks ran, over `Service::monitoring_state`, plus triggering a scheduled task to run on
//! the next scheduler tick (`Service::trigger_scheduled_task`, issue #77).
//!
//! ace3 has no such page. Its `monitoring` service's records and its cron runs' outcomes go to
//! fluent-bit, and its GUI shows neither; 6.7 left `scheduler.runs` for this step to read. The area's
//! `admin:read` gates every route, as the rest of `crate::admin` does; `monitoring:read` gates reading
//! the page and its live fragment, and `monitoring:write` gates triggering a task. The hub shows the
//! page's tile to whoever holds `monitoring:read`.
//!
//! `GET /admin/monitoring` is the page: every scheduled task with its schedule, when it's due, how its
//! last run ended and how many have failed since one succeeded, each a link to its runs; the runs,
//! newest first, of every task or of the one `?task=` names, 50 unless `?runs=` asks for up to 500; and
//! the records each check last emitted, its value as JSON text. For actors holding `monitoring:write`,
//! each non-running task has a Run now form posting to `POST /admin/monitoring/tasks/{task}/run`.
//! While any task is running or due now, Datastar polls `GET /admin/monitoring/live` and morphs the
//! tasks and runs fragment in by its id, bounded by `REFRESH_LIMITS`, stopping once all tasks are idle.
//! A record's value, a run's error and its summary are text other code wrote, some of it holding what
//! people typed, such as a module's or a pool's name: the template escapes each.

use ace_service::{
    ADMIN_READ, Actor, MONITORING_WRITE, MonitorRecord, MonitoringState, ScheduledRun,
    ScheduledTask, ServiceError, valid_task_name,
};
use askama::Template;
use axum::body::Bytes;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::Gui;
use crate::list::{one, pairs};
use crate::session::{Failure, SignedIn, SignedInActor, render, see_other};
use crate::templates::Layout;

/// The page's path.
pub const PAGE: &str = "/admin/monitoring";
/// The live fragment's path, for Datastar polling while a task is running or due.
pub const LIVE: &str = "/admin/monitoring/live";
/// The runs the page lists unless it's asked for more.
pub const DEFAULT_RUNS: i64 = 50;
/// The most runs the page lists.
pub const MAX_RUNS: i64 = 500;
/// The most records the page draws; the rest are counted.
pub const MAX_RECORDS_SHOWN: usize = 1000;
/// How often the live fragment polls while any task is running or due.
pub const REFRESH_SECONDS: u64 = 5;
/// Concurrent live-fragment polls allowed: (total, per actor), matching `cli::REFRESH_LIMITS`.
pub(crate) const REFRESH_LIMITS: (usize, usize) = (32, 4);

/// A scheduled task, as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRow {
    pub name: String,
    /// The page with only this task's runs.
    pub href: String,
    pub schedule: String,
    pub due: String,
    pub running: bool,
    /// How far behind it is, when that is more than a minute: nothing has run it.
    pub overdue: Option<String>,
    pub last_outcome: String,
    /// The last run didn't succeed.
    pub last_failed: bool,
    pub last_ended: String,
    pub last_error: String,
    pub failures: i64,
}

/// A run, as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRow {
    pub task: String,
    pub scheduled_for: String,
    pub node: String,
    pub started: String,
    /// When it ended, or empty while it runs.
    pub ended: String,
    /// Its outcome, or `running`.
    pub outcome: String,
    pub failed: bool,
    pub error: String,
    /// What the task said it did, as JSON text.
    pub summary: String,
}

/// A monitor record, as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRow {
    pub task: String,
    pub path: String,
    pub identifier: String,
    /// The value, as JSON text.
    pub value: String,
    pub emitted: String,
}

/// What the page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitoringView {
    pub tasks: Vec<TaskRow>,
    /// The task whose runs are listed, or empty for every task's.
    pub selected_task: String,
    /// How many runs were requested (carried across Run now submits and live refreshes).
    pub runs_limit: i64,
    pub runs: Vec<RunRow>,
    pub records: Vec<RecordRow>,
    /// How many records aren't drawn.
    pub records_left_out: usize,
    /// Whether the viewer holds `monitoring:write` and sees Run now controls.
    pub can_run: bool,
    /// Whether Datastar should poll `refresh_href` for live task/run updates.
    pub live_refresh: bool,
    pub refresh_href: String,
    pub refresh_seconds: u64,
    pub notice: Option<&'static str>,
    pub problem: Option<String>,
}

/// `/admin/monitoring`.
#[derive(Debug, Template)]
#[template(path = "admin/monitoring.html")]
pub struct MonitoringPage {
    pub layout: Layout,
    pub view: MonitoringView,
}

/// `/admin/monitoring/live`: the tasks and runs fragment Datastar morphs in.
#[derive(Debug, Template)]
#[template(path = "admin/monitoring_live.html")]
struct MonitoringLiveFragment {
    view: MonitoringView,
}

fn time(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// A length of time in its two largest units, such as `3h 12m`.
fn span(seconds: i64) -> String {
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3600,
        seconds % 3600 / 60,
    );
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else if minutes > 0 {
        format!("{minutes}m {}s", seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

fn task_row(task: ScheduledTask) -> TaskRow {
    let href = format!(
        "{PAGE}?{}",
        serde_urlencoded::to_string([("task", task.name.as_str())]).unwrap_or_default()
    );
    TaskRow {
        href,
        schedule: task.schedule,
        due: time(task.due_at),
        running: task.running,
        overdue: (task.overdue_seconds > 60).then(|| span(task.overdue_seconds)),
        last_failed: task
            .last_outcome
            .as_deref()
            .is_some_and(|outcome| outcome != "succeeded"),
        last_outcome: task.last_outcome.unwrap_or_default(),
        last_ended: task.last_ended_at.map(time).unwrap_or_default(),
        last_error: task.last_error.unwrap_or_default(),
        failures: task.failures_since_success,
        name: task.name,
    }
}

fn run_row(run: ScheduledRun) -> RunRow {
    RunRow {
        task: run.task,
        scheduled_for: time(run.scheduled_for),
        node: run.node,
        started: time(run.started_at),
        ended: run.ended_at.map(time).unwrap_or_default(),
        failed: run
            .outcome
            .as_deref()
            .is_some_and(|outcome| outcome != "succeeded"),
        outcome: run.outcome.unwrap_or_else(|| "running".to_owned()),
        error: run.error.unwrap_or_default(),
        summary: run.summary.map(|s| s.to_string()).unwrap_or_default(),
    }
}

fn record_row(record: MonitorRecord) -> RecordRow {
    RecordRow {
        task: record.task,
        path: record.path,
        identifier: record.identifier.unwrap_or_default(),
        value: record.value.to_string(),
        emitted: time(record.emitted_at),
    }
}

fn fragment_href(base: &str, task: Option<&str>, runs: i64, done: Option<&str>) -> String {
    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(task) = task {
        query.push(("task", task.to_owned()));
    }
    if runs != DEFAULT_RUNS {
        query.push(("runs", runs.to_string()));
    }
    if let Some(done) = done {
        query.push(("done", done.to_owned()));
    }
    if query.is_empty() {
        base.to_owned()
    } else {
        format!(
            "{base}?{}",
            serde_urlencoded::to_string(&query).unwrap_or_default()
        )
    }
}

fn notice(done: Option<&str>) -> Option<&'static str> {
    match done {
        Some("triggered") => {
            Some("Scheduled task marked due; the next scheduler tick will run it.")
        }
        Some("already_due") => {
            Some("Scheduled task is already due; the next scheduler tick will run it.")
        }
        _ => None,
    }
}

/// The page's view of the state, with `task`'s runs asked for.
pub fn monitoring_view(state: MonitoringState, task: Option<&str>) -> MonitoringView {
    let live_refresh = state
        .tasks
        .iter()
        .any(|t| t.running || t.overdue_seconds > 0);
    let records_left_out = state.records.len().saturating_sub(MAX_RECORDS_SHOWN);
    MonitoringView {
        tasks: state.tasks.into_iter().map(task_row).collect(),
        selected_task: task.unwrap_or_default().to_owned(),
        runs_limit: DEFAULT_RUNS,
        runs: state.runs.into_iter().map(run_row).collect(),
        records: state
            .records
            .into_iter()
            .take(MAX_RECORDS_SHOWN)
            .map(record_row)
            .collect(),
        records_left_out,
        can_run: false,
        live_refresh,
        refresh_href: fragment_href(LIVE, task, DEFAULT_RUNS, None),
        refresh_seconds: REFRESH_SECONDS,
        notice: None,
        problem: None,
    }
}

/// The page's query: anything that doesn't read takes its default.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct PageQuery {
    task: Option<String>,
    runs: Option<String>,
    done: Option<String>,
}

fn parse_task(raw: Option<&str>) -> Option<&str> {
    raw.filter(|task| valid_task_name(task))
}

fn parse_runs(raw: Option<&str>) -> i64 {
    raw.and_then(|runs| runs.parse::<i64>().ok())
        .map_or(DEFAULT_RUNS, |runs| runs.clamp(1, MAX_RUNS))
}

async fn enter(
    gui: &Gui,
    actor: &Actor,
    parts: &Parts,
    action: &'static str,
) -> Result<(), Failure> {
    crate::session::require(
        gui,
        actor,
        &ADMIN_READ,
        action,
        "The administration area needs admin:read. Ask an administrator.",
        parts,
    )
    .await
}

async fn load_view(
    gui: &Gui,
    actor: &Actor,
    task: Option<&str>,
    runs: i64,
    done: Option<&str>,
    problem: Option<String>,
    include_records: bool,
) -> Result<MonitoringView, ServiceError> {
    let state = if include_records {
        gui.service.monitoring_state(actor, task, runs).await?
    } else {
        gui.service
            .monitoring_tasks_state(actor, task, runs)
            .await?
    };
    let can_run = gui.service.allowed(actor, &MONITORING_WRITE).await?;
    let mut view = monitoring_view(state, task);
    view.runs_limit = runs;
    view.can_run = can_run;
    view.notice = notice(done);
    view.problem = problem;
    if matches!(done, Some("triggered" | "already_due")) {
        view.live_refresh = true;
    }
    view.refresh_href = fragment_href(LIVE, task, runs, None);
    Ok(view)
}

/// `GET /admin/monitoring`.
pub(crate) async fn page(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts, "gui:monitoring").await {
        return failure.into_response();
    }
    let query = query.map(|Query(q)| q).unwrap_or_default();
    // a name that couldn't be a task's lists every task's runs
    let task = parse_task(query.task.as_deref());
    let runs = parse_runs(query.runs.as_deref());
    match load_view(
        &gui,
        &viewer.actor,
        task,
        runs,
        query.done.as_deref(),
        None,
        true,
    )
    .await
    {
        Ok(view) => render(&MonitoringPage {
            layout: viewer.layout,
            view,
        }),
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}

/// `GET /admin/monitoring/live`: the tasks and runs fragment for Datastar polling.
pub(crate) async fn live(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    let Some(_place) = gui.monitoring_refreshes.admit(&viewer.actor) else {
        tracing::warn!(
            actor = %viewer.actor,
            "a monitoring refresh was refused: too many are running"
        );
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match gui
        .service
        .require(&viewer.actor, &ADMIN_READ, "gui:monitoring_live")
        .await
    {
        Ok(()) => {}
        Err(ServiceError::PermissionDenied { .. }) => return StatusCode::FORBIDDEN.into_response(),
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    }
    let query = query.map(|Query(q)| q).unwrap_or_default();
    let task = parse_task(query.task.as_deref());
    let runs = parse_runs(query.runs.as_deref());
    match load_view(&gui, &viewer.actor, task, runs, None, None, false).await {
        Ok(view) => render(&MonitoringLiveFragment { view }),
        Err(ServiceError::PermissionDenied { .. }) => StatusCode::FORBIDDEN.into_response(),
        Err(error) => {
            tracing::error!(
                actor = %viewer.actor,
                task,
                error = &error as &dyn std::error::Error,
                "a monitoring refresh failed",
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /admin/monitoring/tasks/{task}/run`: marks a scheduled task due for the next tick.
pub(crate) async fn run_task(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    task: Result<Path<String>, PathRejection>,
    body: Bytes,
) -> Response {
    if let Err(failure) = enter(&gui, &viewer.actor, &parts, "gui:monitoring_run").await {
        return failure.into_response();
    }
    let Ok(Path(task)) = task else {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "A scheduled task's name is lowercase letters, digits and _.",
            &parts,
        )
        .into_response();
    };
    let form = pairs(&body);
    let selected_task = parse_task(one(&form, "task")).map(str::to_owned);
    let runs = parse_runs(one(&form, "runs"));
    match gui
        .service
        .trigger_scheduled_task(&viewer.actor, &task)
        .await
    {
        Ok(triggered) => {
            let done = if triggered.already_due {
                "already_due"
            } else {
                "triggered"
            };
            see_other(
                &fragment_href(PAGE, selected_task.as_deref(), runs, Some(done)),
                None,
            )
        }
        Err(ServiceError::Conflict(why)) => {
            match load_view(
                &gui,
                &viewer.actor,
                selected_task.as_deref(),
                runs,
                None,
                Some(why),
                true,
            )
            .await
            {
                Ok(view) => {
                    let layout = viewer.layout(&gui, &parts).await;
                    let mut response = render(&MonitoringPage { layout, view });
                    *response.status_mut() = StatusCode::CONFLICT;
                    response
                }
                Err(error) => Failure::from_service(error, &parts).into_response(),
            }
        }
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}
