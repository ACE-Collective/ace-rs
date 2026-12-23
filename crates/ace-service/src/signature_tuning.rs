//! The signature tuning queue (PLAN.md 5.17): ace3's `saq/signature_tuning.py`, the reads and writes of
//! its `/api/v2/signatures/tuning` and of its disposition dialog's Request signature tuning
//! (ace3's `docs/SIGNATURE_TUNING.md`).
//!
//! An analyst who dispositions an alert as a false positive may ask for the signatures that fired on it to
//! be tuned. Each signature has at most one active item (open or in progress) at a time, and each request
//! is one alert's for one signature, at the version that fired on it. A holder of `signature:tune` moves an
//! item to in progress, tuned or declined; tuned and declined are final, and the signature's next request
//! opens a new item.
//!
//! As in ace3:
//! - Writing requests needs `alert:write`. It's one transaction for every alert, and it finds or opens the
//!   items in signature order, so two dispositions over the same signatures lock them in the same order.
//!   A request that exists already isn't written again, and an item's `last_requested_at` moves only when
//!   a request joins it. A signature is requested at its newest detection on the alert (by time, then id);
//!   a new item's family is the newest of those detections', and an item's requests are written in the
//!   order their detections were made. The audit row is written only when a request was.
//! - Whether a request is live, its alert's disposition in the FP class, is never stored: it's read from
//!   the alert each time, so no disposition writer has a hook.
//! - Reading the queue needs `signature:read`, and an item's requests `alert:read` too. With no filter
//!   the list is the queue: the active items with a live request. It pages by id, or by
//!   (`updated_at`, id) with `changed_since`, holding back a change younger than the settle window.
//! - A state change needs `signature:tune`; a comment goes only with tuned or declined, a version only
//!   with tuned.
//! - Withdrawing a request needs `alert:write`, and the requester may withdraw their own, a holder of
//!   `signature:tune` anyone's. A closed item's requests are its history and can't be withdrawn. The last
//!   request withdrawn declines its item, "all requests withdrawn", and any other moves its `updated_at`.
//! - Every write is audited, and logged at INFO with its ids.
//! - Nothing is notified, emailed or indexed: ace3 does none of these for the queue.
//!
//! What differs:
//! - ace3 scopes an item's requests, and a withdrawal, to the alerts its node shows. ace-rs has one
//!   database and no node scope, so there's nothing to scope.
//! - One active item per signature is a partial unique index (migration 0101), where ace3 keeps a nullable
//!   `active` column in its unique key.
//! - A detection may have no signature version here, so a request may have none; the item's `versions`
//!   leave it out. ace3's detections always have one.
//! - A detection without a signature is no signature to tune, and an alert whose detections all lack one
//!   is reported as having none. Nor is a signature uuid longer than ace3's 36 characters, which ace3's
//!   detections can't hold and ace-rs's can: it's neither listed nor requested, so one such detection
//!   doesn't fail the request for the alert's others.
//! - A request names who made it by their user, None for an API key without an owner or one of ACE's
//!   components, which only a holder of `signature:tune` can then withdraw, as ace3's for a deleted user.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::actor::Actor;
use crate::alerts::page_limit;
use crate::filters::{FilterEntry, FilterScreen, Resolved, split};
use crate::gate::{Audited, Change, Recorded, Target, holds, require};
use crate::observable_comments::normalize_comment;
use crate::permission::{ALERT_READ, ALERT_WRITE, SIGNATURE_READ, SIGNATURE_TUNE};
use crate::routing::acting_user;
use crate::svs_decisions::FeedCursor;
use crate::{Service, ServiceError};

/// The most alerts one request write takes: twice the alert list's largest page.
pub const MAX_TUNING_ALERTS: usize = 1000;
/// The most items one page of the queue holds.
pub const MAX_TUNING_ITEMS_PAGE: u32 = 1000;
/// The most requests one page of an item's requests holds.
pub const MAX_TUNING_REQUESTS_PAGE: u32 = 1000;
/// The longest resolution comment: ace3's `Text` column.
pub const MAX_RESOLUTION_COMMENT: usize = 65535;
/// The longest resolution version: ace3's.
pub const MAX_RESOLUTION_VERSION: usize = 64;
/// The resolution comment of an item ACE declined because its last request was withdrawn.
pub const ALL_REQUESTS_WITHDRAWN: &str = "all requests withdrawn";

/// Where an item stands (ace3's `TuningState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TuningState {
    Open,
    InProgress,
    Tuned,
    Declined,
}

impl TuningState {
    pub const ALL: [TuningState; 4] = [
        TuningState::Open,
        TuningState::InProgress,
        TuningState::Tuned,
        TuningState::Declined,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TuningState::Open => "open",
            TuningState::InProgress => "in_progress",
            TuningState::Tuned => "tuned",
            TuningState::Declined => "declined",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.as_str() == text)
    }

    /// Open or in progress: the item collects requests.
    pub fn is_active(self) -> bool {
        matches!(self, TuningState::Open | TuningState::InProgress)
    }

    /// The states this one may become (ace3's `TRANSITIONS`); none from a final state.
    pub fn may_become(self, to: TuningState) -> bool {
        match self {
            TuningState::Open => to != TuningState::Open,
            TuningState::InProgress => to != TuningState::InProgress,
            TuningState::Tuned | TuningState::Declined => false,
        }
    }
}

impl std::fmt::Display for TuningState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a request write did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TuningRequested {
    /// The distinct signatures requested over every alert, sorted.
    pub signatures: Vec<String>,
    /// The requests written; one that existed already isn't written again.
    pub created: usize,
    /// The items the requests went to, in signature order.
    pub items: Vec<i64>,
    /// The alerts named that have no detection with a signature, so nothing to request.
    pub alerts_without_detections: Vec<Uuid>,
}

/// One signature in the queue, with the requests that arrived while it was active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningItem {
    pub id: i64,
    pub signature_uuid: String,
    /// yara, hunt, observable_modifier or builtin, from the detection that opened it.
    pub signature_family: Option<String>,
    pub state: TuningState,
    pub opened_at: DateTime<Utc>,
    /// When the last request joined it.
    pub last_requested_at: DateTime<Utc>,
    /// When it last changed: the `changed_since` key. A request going dead because its alert was
    /// dispositioned again doesn't move it.
    pub updated_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    /// The username of whoever closed it; None once that user is deleted, or when ACE did.
    pub closed_by: Option<String>,
    /// Its requests whose alert's disposition is still in the FP class.
    pub live_requests: i64,
    pub total_requests: i64,
    /// The distinct signature versions requested, sorted.
    pub versions: Vec<String>,
    /// The version it was tuned at.
    pub resolution_version: Option<String>,
    pub resolution_comment: Option<String>,
}

/// One analyst's request that an item's signature be tuned because of one alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningRequest {
    pub id: i64,
    /// None for a monitor's request, which names its monitor instead.
    pub alert: Option<Uuid>,
    pub monitor: Option<String>,
    /// What the monitor saw.
    pub monitor_reference: Option<String>,
    /// The version that fired on the alert.
    pub signature_version: Option<String>,
    /// The requester's username; None once that user is deleted.
    pub requested_by: Option<String>,
    pub requested_at: DateTime<Utc>,
    /// The disposition comment, if there was one.
    pub comment: Option<String>,
    /// The alert's disposition is still in the FP class.
    pub live: bool,
    /// Whether the reader may withdraw it now.
    pub can_withdraw: bool,
}

/// Which items to list.
#[derive(Debug, Clone)]
pub struct TuningQuery {
    /// The screen's filters; none lists the queue, the active items with a live request.
    pub filters: Vec<FilterEntry>,
    /// Only items changed at or after this, by (`updated_at`, id).
    pub changed_since: Option<DateTime<Utc>>,
    /// The timezone relative date filters resolve in.
    pub tz: Tz,
}

impl Default for TuningQuery {
    fn default() -> Self {
        TuningQuery {
            filters: Vec::new(),
            changed_since: None,
            tz: Tz::UTC,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningItemPage {
    pub items: Vec<TuningItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuningRequestPage {
    pub requests: Vec<TuningRequest>,
    pub next_cursor: Option<String>,
}

/// A signature on an alert, as its disposition dialog lists it, with where it stands in the queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertSignature {
    pub signature_uuid: String,
    /// Its first detection's family and description.
    pub family: Option<String>,
    pub description: String,
    /// None when the signature was never queued.
    pub status: Option<AlertTuningStatus>,
}

/// One signature's newest item, as an alert's disposition dialog shows it: its active item, or else the
/// last one closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertTuningStatus {
    pub item: i64,
    pub state: TuningState,
    pub opened_at: DateTime<Utc>,
    /// Of an active item.
    pub live_requests: i64,
    /// Of a closed item.
    pub closed_at: Option<DateTime<Utc>>,
    pub resolution_comment: Option<String>,
    /// This alert's own request on the active item.
    pub request: Option<i64>,
    /// Whether the reader may withdraw that request.
    pub can_withdraw: bool,
}

impl AlertTuningStatus {
    /// The status as the dialog words it (ace3's `_tuning_status_text`).
    pub fn text(&self) -> String {
        let state = self.state.as_str().replace('_', " ");
        match self.closed_at {
            Some(closed) if !self.state.is_active() => {
                format!("{state} {}", closed.format("%Y-%m-%d %H:%M:%S UTC"))
            }
            _ => {
                let requests = if self.live_requests == 1 {
                    "1 live request".to_owned()
                } else {
                    format!("{} live requests", self.live_requests)
                };
                format!(
                    "{state} · {requests} · opened {}",
                    self.opened_at.format("%Y-%m-%d %H:%M:%S UTC")
                )
            }
        }
    }
}

/// What a withdrawal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawal {
    pub request: i64,
    pub item: i64,
    /// None for a monitor's request.
    pub alert: Option<Uuid>,
    pub signature_uuid: String,
    /// The requester; None once that user is deleted.
    pub requester: Option<Uuid>,
    /// The item had no requests left, so ACE declined it.
    pub closed: bool,
}

/// Whether `caller` may withdraw a request by `requester`, the item's state aside (ace3's
/// `may_withdraw`): the requester, or a holder of `signature:tune`. A request whose user is gone only the
/// latter.
fn may_withdraw(requester: Option<Uuid>, caller: Option<Uuid>, may_withdraw_any: bool) -> bool {
    may_withdraw_any || (requester.is_some() && requester == caller)
}

/// Where an items page starts: after an id, or after an (updated_at, id). Its cursor is the SVS feeds'
/// `FeedCursor`, which refuses one from the other order.
struct After {
    id: Option<i64>,
    updated_at: Option<DateTime<Utc>>,
}

fn after(cursor: Option<&str>, by_update: bool) -> Result<After, ServiceError> {
    let cursor = cursor
        .map(|text| FeedCursor::decode(text, by_update))
        .transpose()?;
    Ok(After {
        id: cursor.as_ref().map(|c| c.id),
        updated_at: cursor.and_then(|c| c.at),
    })
}

/// The screen's filters as the list's SQL takes them: each filter's values and its inverse's.
struct Params {
    queue: bool,
    signatures: [Option<Vec<String>>; 2],
    families: [Option<Vec<String>>; 2],
    states: [Option<Vec<String>>; 2],
    live: [Option<Vec<String>>; 2],
    requested: [Option<Vec<DateTime<Utc>>>; 4],
    closed: [Option<Vec<DateTime<Utc>>>; 4],
}

fn params(query: &TuningQuery) -> Result<Params, ServiceError> {
    let f = Resolved::new(
        FilterScreen::SignatureTuning,
        &query.filters,
        Utc::now(),
        query.tz,
    )?;
    let ((r1, r2), (r3, r4)) = (
        split(f.windows("last_requested", false)?),
        split(f.windows("last_requested", true)?),
    );
    let ((c1, c2), (c3, c4)) = (
        split(f.windows("closed", false)?),
        split(f.windows("closed", true)?),
    );
    Ok(Params {
        queue: query.filters.is_empty(),
        signatures: [f.names("signature", false), f.names("signature", true)],
        families: [f.names("family", false), f.names("family", true)],
        states: [f.names("state", false), f.names("state", true)],
        live: [
            f.names("has_live_requests", false),
            f.names("has_live_requests", true),
        ],
        requested: [r1, r2, r3, r4],
        closed: [c1, c2, c3, c4],
    })
}

struct ItemRow {
    id: i64,
    signature_uuid: String,
    signature_family: Option<String>,
    state: String,
    opened_at: DateTime<Utc>,
    last_requested_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    closed_at: Option<DateTime<Utc>>,
    closed_by: Option<String>,
    resolution_version: Option<String>,
    resolution_comment: Option<String>,
}

fn state_of(text: &str) -> Result<TuningState, ServiceError> {
    TuningState::parse(text).ok_or_else(|| {
        ServiceError::from(ace_core::DbError::Decode(format!(
            "a tuning item's state {text:?}"
        )))
    })
}

/// A page of items matching `p`, after `after`, by id or by (updated_at, id).
async fn list(
    conn: &mut sqlx::PgConnection,
    p: &Params,
    fp: &[String],
    changed_since: Option<DateTime<Utc>>,
    after: &After,
    limit: i64,
    settle: f64,
) -> Result<Vec<ItemRow>, sqlx::Error> {
    sqlx::query_as!(
        ItemRow,
        r#"WITH matched AS (
               SELECT i.*, EXISTS (
                          SELECT FROM tuning.requests q LEFT JOIN analysis.roots r ON r.id = q.root_id
                          WHERE q.item_id = i.id
                            AND (q.monitor IS NOT NULL OR r.disposition = ANY ($1))) AS live
               FROM tuning.items i
           )
           SELECT i.id AS "id!", i.signature_uuid AS "signature_uuid!", i.signature_family,
                  i.state AS "state!", i.opened_at AS "opened_at!",
                  i.last_requested_at AS "last_requested_at!", i.updated_at AS "updated_at!",
                  i.closed_at, u.username::text AS "closed_by?", i.resolution_version,
                  i.resolution_comment
           FROM matched i LEFT JOIN service.users u ON u.id = i.closed_by_user_id
           -- no filter: the queue, the active items with a live request
           WHERE (NOT $2::boolean OR (i.state IN ('open', 'in_progress') AND i.live))
             AND ($3::text[] IS NULL OR i.signature_uuid = ANY ($3))
             AND ($4::text[] IS NULL OR NOT i.signature_uuid = ANY ($4))
             -- an inverted Family finds an item with none too
             AND ($5::text[] IS NULL OR i.signature_family = ANY ($5))
             AND ($6::text[] IS NULL OR NOT COALESCE(i.signature_family = ANY ($6), false))
             AND ($7::text[] IS NULL OR i.state = ANY ($7))
             AND ($8::text[] IS NULL OR NOT i.state = ANY ($8))
             -- Has Live Requests: true, false or both
             AND ($9::text[] IS NULL OR i.live::text = ANY ($9))
             AND ($10::text[] IS NULL OR NOT i.live::text = ANY ($10))
             AND ($11::timestamptz[] IS NULL OR EXISTS (
                   SELECT FROM unnest($11::timestamptz[], $12::timestamptz[]) w(b, e)
                   WHERE i.last_requested_at BETWEEN w.b AND w.e))
             AND ($13::timestamptz[] IS NULL OR NOT EXISTS (
                   SELECT FROM unnest($13::timestamptz[], $14::timestamptz[]) w(b, e)
                   WHERE i.last_requested_at BETWEEN w.b AND w.e))
             -- an inverted Closed finds an open item too
             AND ($15::timestamptz[] IS NULL OR EXISTS (
                   SELECT FROM unnest($15::timestamptz[], $16::timestamptz[]) w(b, e)
                   WHERE i.closed_at BETWEEN w.b AND w.e))
             AND ($17::timestamptz[] IS NULL OR NOT EXISTS (
                   SELECT FROM unnest($17::timestamptz[], $18::timestamptz[]) w(b, e)
                   WHERE i.closed_at BETWEEN w.b AND w.e))
             -- changed since, and settled: a change shows once it's $19 seconds old, so a pull resumed
             -- from its last time never misses one whose transaction committed late
             AND ($20::timestamptz IS NULL
                  OR (i.updated_at >= $20 AND i.updated_at < now() - make_interval(secs => $19)))
             AND ($21::bigint IS NULL
                  OR CASE WHEN $20::timestamptz IS NULL THEN i.id > $21
                          ELSE (i.updated_at, i.id) > ($22::timestamptz, $21) END)
           ORDER BY CASE WHEN $20::timestamptz IS NULL THEN NULL ELSE i.updated_at END, i.id
           LIMIT $23"#,
        fp,
        p.queue,
        p.signatures[0].as_deref(),
        p.signatures[1].as_deref(),
        p.families[0].as_deref(),
        p.families[1].as_deref(),
        p.states[0].as_deref(),
        p.states[1].as_deref(),
        p.live[0].as_deref(),
        p.live[1].as_deref(),
        p.requested[0].as_deref(),
        p.requested[1].as_deref(),
        p.requested[2].as_deref(),
        p.requested[3].as_deref(),
        p.closed[0].as_deref(),
        p.closed[1].as_deref(),
        p.closed[2].as_deref(),
        p.closed[3].as_deref(),
        settle,
        changed_since,
        after.id,
        after.updated_at,
        limit,
    )
    .fetch_all(&mut *conn)
    .await
}

/// Each item's request counts and versions, in one query whatever the number of items.
async fn with_counts(
    conn: &mut sqlx::PgConnection,
    rows: Vec<ItemRow>,
    fp: &[String],
) -> Result<Vec<TuningItem>, ServiceError> {
    let ids: Vec<i64> = rows.iter().map(|row| row.id).collect();
    let mut counts: HashMap<i64, (i64, i64, Vec<String>)> = sqlx::query!(
        r#"SELECT q.item_id, count(*) AS "total!",
                  count(*) FILTER (WHERE q.monitor IS NOT NULL OR r.disposition = ANY ($2)) AS "live!",
                  COALESCE(array_agg(DISTINCT q.signature_version ORDER BY q.signature_version)
                               FILTER (WHERE q.signature_version IS NOT NULL), '{}') AS "versions!"
           FROM tuning.requests q LEFT JOIN analysis.roots r ON r.id = q.root_id
           WHERE q.item_id = ANY ($1)
           GROUP BY q.item_id"#,
        &ids,
        fp,
    )
    .fetch_all(&mut *conn)
    .await?
    .into_iter()
    .map(|row| (row.item_id, (row.live, row.total, row.versions)))
    .collect();
    rows.into_iter()
        .map(|row| {
            let (live_requests, total_requests, versions) =
                counts.remove(&row.id).unwrap_or_default();
            Ok(TuningItem {
                id: row.id,
                state: state_of(&row.state)?,
                signature_uuid: row.signature_uuid,
                signature_family: row.signature_family,
                opened_at: row.opened_at,
                last_requested_at: row.last_requested_at,
                updated_at: row.updated_at,
                closed_at: row.closed_at,
                closed_by: row.closed_by,
                live_requests,
                total_requests,
                versions,
                resolution_version: row.resolution_version,
                resolution_comment: row.resolution_comment,
            })
        })
        .collect()
}

async fn item_by_id(
    conn: &mut sqlx::PgConnection,
    id: i64,
    fp: &[String],
) -> Result<TuningItem, ServiceError> {
    let row = sqlx::query_as!(
        ItemRow,
        r#"SELECT i.id, i.signature_uuid, i.signature_family, i.state, i.opened_at,
                  i.last_requested_at, i.updated_at, i.closed_at, u.username::text AS "closed_by?",
                  i.resolution_version, i.resolution_comment
           FROM tuning.items i LEFT JOIN service.users u ON u.id = i.closed_by_user_id
           WHERE i.id = $1"#,
        id,
    )
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| no_item(id))?;
    let mut items = with_counts(conn, vec![row], fp).await?;
    Ok(items.remove(0))
}

fn no_item(id: i64) -> ServiceError {
    ServiceError::NotFound(format!("signature tuning item {id}"))
}

fn no_request(id: i64) -> ServiceError {
    ServiceError::NotFound(format!("signature tuning request {id}"))
}

/// What a request write's audit row records.
#[derive(Serialize)]
struct Requested<'a> {
    alerts: &'a [Uuid],
    signatures: &'a [String],
    created: usize,
}

impl Recorded for Requested<'_> {}

#[derive(Serialize)]
struct MonitorRequested<'a> {
    signature_uuid: &'a str,
    monitor: &'a str,
    reference: &'a str,
}

impl Recorded for MonitorRequested<'_> {}

/// A state change's before and after.
#[derive(Serialize)]
struct ItemState<'a> {
    state: TuningState,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolution_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolution_comment: Option<&'a str>,
}

impl Recorded for ItemState<'_> {}

#[derive(Serialize)]
struct OfSignature<'a> {
    signature_uuid: &'a str,
}

impl Recorded for OfSignature<'_> {}

/// A withdrawn request, whole, since its row is gone.
#[derive(Serialize)]
struct Withdrawn<'a> {
    item: i64,
    alert: Option<Uuid>,
    signature_uuid: &'a str,
    signature_version: Option<&'a str>,
    requester: Option<Uuid>,
    requested_at: DateTime<Utc>,
    comment: Option<&'a str>,
    /// Its item had no requests left, so it was declined.
    item_declined: bool,
}

impl Recorded for Withdrawn<'_> {}

/// One alert's newest detection of one signature.
struct Latest {
    root_id: Uuid,
    signature_uuid: String,
    signature_version: Option<String>,
    signature_family: Option<String>,
    created_at: DateTime<Utc>,
    id: i64,
}

impl Service {
    /// Requests tuning of every signature on each of these alerts, or only of `signatures` when given, as
    /// the actor, with the disposition comment, normalized, on each request (ace3's `request_tuning`). It
    /// needs `alert:write`. One transaction for all of them; the module's docs say what it writes. A named
    /// signature with no detection on the alerts requests nothing, and an empty list requests nothing.
    pub async fn request_signature_tuning(
        &self,
        actor: &Actor,
        alerts: &[Uuid],
        comment: Option<&str>,
        signatures: Option<&[String]>,
    ) -> Result<TuningRequested, ServiceError> {
        let mut seen = BTreeSet::new();
        let alerts: Vec<Uuid> = alerts.iter().copied().filter(|a| seen.insert(*a)).collect();
        if alerts.len() > MAX_TUNING_ALERTS {
            return Err(ServiceError::InvalidRequest(format!(
                "tuning is requested for at most {MAX_TUNING_ALERTS} alerts at once"
            )));
        }
        if alerts.is_empty() || signatures.is_some_and(<[String]>::is_empty) {
            return Ok(TuningRequested::default());
        }
        let comment = comment
            .map(normalize_comment)
            .filter(|text| !text.is_empty());
        if comment
            .as_ref()
            .is_some_and(|text| text.chars().count() > MAX_RESOLUTION_COMMENT)
        {
            return Err(ServiceError::InvalidRequest(format!(
                "a comment is at most {MAX_RESOLUTION_COMMENT} characters"
            )));
        }
        let chosen: Option<Vec<String>> = signatures.map(<[String]>::to_vec);
        let (alerts, comment, chosen) = (&alerts, comment.as_deref(), &chosen);
        let user = acting_user(actor).map(|user| user.0);
        let requested = self
            .gate
            .write(actor, "request_signature_tuning", &ALERT_WRITE, &|tx| {
                Box::pin(async move {
                    // each alert's newest detection of each signature, by time then id; a uuid that's
                    // empty or longer than ace3's 36 characters is none ace3 would have recorded, so it's
                    // left out rather than fail every request on the table's check
                    let latest = sqlx::query_as!(
                        Latest,
                        r#"SELECT DISTINCT ON (d.root_id, d.signature_uuid)
                                  d.root_id, d.signature_uuid AS "signature_uuid!",
                                  d.signature_version, d.signature_family, d.created_at, d.id
                           FROM analysis.detections d
                           WHERE d.root_id = ANY ($1) AND length(d.signature_uuid) BETWEEN 1 AND 36
                           ORDER BY d.root_id, d.signature_uuid, d.created_at DESC, d.id DESC"#,
                        alerts,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let existing: BTreeSet<Uuid> = sqlx::query_scalar!(
                        "SELECT id FROM analysis.roots WHERE id = ANY ($1)",
                        alerts,
                    )
                    .fetch_all(tx.conn())
                    .await?
                    .into_iter()
                    .collect();
                    let with_detections: BTreeSet<Uuid> =
                        latest.iter().map(|row| row.root_id).collect();
                    let alerts_without_detections: Vec<Uuid> = alerts
                        .iter()
                        .filter(|a| existing.contains(a) && !with_detections.contains(a))
                        .copied()
                        .collect();
                    let mut by_signature: BTreeMap<&str, Vec<&Latest>> = BTreeMap::new();
                    for row in &latest {
                        if chosen
                            .as_ref()
                            .is_none_or(|chosen| chosen.contains(&row.signature_uuid))
                        {
                            by_signature
                                .entry(row.signature_uuid.as_str())
                                .or_default()
                                .push(row);
                        }
                    }
                    let signatures: Vec<String> =
                        by_signature.keys().map(|s| (*s).to_owned()).collect();
                    if signatures.is_empty() {
                        return Ok(Audited::unchanged(TuningRequested {
                            alerts_without_detections,
                            ..TuningRequested::default()
                        }));
                    }
                    // a new item's family is the newest of the signature's detections'
                    let families: Vec<Option<String>> = by_signature
                        .values()
                        .map(|rows| {
                            rows.iter()
                                .max_by_key(|row| (row.created_at, row.id))
                                .and_then(|row| row.signature_family.clone())
                        })
                        .collect();
                    // finds or opens each signature's active item in signature order, locking it, so
                    // writers over the same signatures lock them in the same order; the update changes
                    // nothing, so it doesn't move updated_at
                    let items: HashMap<String, i64> = sqlx::query!(
                        r#"INSERT INTO tuning.items (signature_uuid, signature_family, state)
                           SELECT s.signature_uuid, s.family, 'open'
                           FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS s (signature_uuid, family, at)
                           ORDER BY s.at
                           ON CONFLICT (signature_uuid) WHERE state IN ('open', 'in_progress')
                           DO UPDATE SET signature_uuid = EXCLUDED.signature_uuid
                           RETURNING id, signature_uuid"#,
                        &signatures,
                        &families as &[Option<String>],
                    )
                    .fetch_all(tx.conn())
                    .await?
                    .into_iter()
                    .map(|row| (row.signature_uuid, row.id))
                    .collect();
                    let (mut item_ids, mut roots, mut uuids, mut versions) =
                        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                    for (signature, rows) in &mut by_signature {
                        let item = items[*signature];
                        // in the order the detections were made, as ace3 writes them, so an item's
                        // requests list in that order
                        rows.sort_by_key(|row| (row.created_at, row.id));
                        for row in rows.iter() {
                            item_ids.push(item);
                            roots.push(row.root_id);
                            uuids.push(row.signature_uuid.clone());
                            versions.push(row.signature_version.clone());
                        }
                    }
                    let joined: Vec<i64> = sqlx::query_scalar!(
                        r#"INSERT INTO tuning.requests
                               (item_id, root_id, signature_uuid, signature_version, user_id, comment)
                           SELECT r.item_id, r.root_id, r.signature_uuid, r.version, $5, $6
                           FROM unnest($1::bigint[], $2::uuid[], $3::text[], $4::text[])
                                WITH ORDINALITY AS r (item_id, root_id, signature_uuid, version, at)
                           ORDER BY r.at
                           ON CONFLICT (item_id, root_id, signature_uuid) DO NOTHING
                           RETURNING item_id"#,
                        &item_ids,
                        &roots,
                        &uuids,
                        &versions as &[Option<String>],
                        user,
                        comment,
                    )
                    .fetch_all(tx.conn())
                    .await
                    .map_err(|error| {
                        let missing = error
                            .as_database_error()
                            .is_some_and(|error| error.is_foreign_key_violation());
                        match user {
                            Some(user) if missing => ServiceError::NoUser(user),
                            _ => error.into(),
                        }
                    })?;
                    let gained: BTreeSet<i64> = joined.iter().copied().collect();
                    if !gained.is_empty() {
                        sqlx::query!(
                            "UPDATE tuning.items SET last_requested_at = clock_timestamp()
                             WHERE id = ANY ($1)",
                            &gained.iter().copied().collect::<Vec<i64>>(),
                        )
                        .execute(tx.conn())
                        .await?;
                    }
                    let requested = TuningRequested {
                        items: signatures.iter().map(|s| items[s]).collect(),
                        signatures,
                        created: joined.len(),
                        alerts_without_detections,
                    };
                    if requested.created == 0 {
                        return Ok(Audited::unchanged(requested));
                    }
                    let change = Change::added(
                        Target::tuning_items(&requested.items),
                        &Requested {
                            alerts,
                            signatures: &requested.signatures,
                            created: requested.created,
                        },
                    )?;
                    Ok(Audited::changed(requested, change))
                })
            })
            .await?;
        if requested.created > 0 {
            tracing::info!(
                alert_uuids = ?alerts,
                signature_uuids = ?requested.signatures,
                tuning_item_ids = ?requested.items,
                created = requested.created,
                "requested signature tuning"
            );
        }
        Ok(requested)
    }

    /// A monitor's request that one signature be tuned, with no alert (ace3's
    /// `request_monitor_tuning`): it joins the signature's open item, or opens one, and `comment`
    /// carries the evidence. `reference` names what the monitor saw; the same monitor and reference
    /// on the open item writes nothing. Returns the item and whether a request was written. It needs
    /// `alert:write`.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_monitor_tuning(
        &self,
        actor: &Actor,
        signature_uuid: &str,
        signature_family: Option<&str>,
        signature_version: Option<&str>,
        monitor: &str,
        reference: &str,
        comment: Option<&str>,
    ) -> Result<(i64, bool), ServiceError> {
        for (name, value, limit) in [
            ("signature", signature_uuid, 36),
            ("monitor", monitor, 64),
            ("reference", reference, 255),
        ] {
            if value.is_empty() || value.chars().count() > limit {
                return Err(ServiceError::InvalidRequest(format!(
                    "a monitor's tuning request needs a {name} of 1 to {limit} characters"
                )));
            }
        }
        let comment = comment
            .map(normalize_comment)
            .filter(|text| !text.is_empty());
        let comment = comment.as_deref();
        let user = acting_user(actor).map(|user| user.0);
        let (item, created) = self
            .gate
            .write(actor, "request_monitor_tuning", &ALERT_WRITE, &|tx| {
                Box::pin(async move {
                    let item = sqlx::query_scalar!(
                        r#"INSERT INTO tuning.items (signature_uuid, signature_family, state)
                           VALUES ($1, $2, 'open')
                           ON CONFLICT (signature_uuid) WHERE state IN ('open', 'in_progress')
                           DO UPDATE SET signature_uuid = EXCLUDED.signature_uuid
                           RETURNING id"#,
                        signature_uuid,
                        signature_family,
                    )
                    .fetch_one(tx.conn())
                    .await?;
                    let written = sqlx::query!(
                        r#"INSERT INTO tuning.requests
                               (item_id, signature_uuid, signature_version, user_id, comment, monitor,
                                monitor_reference)
                           VALUES ($1, $2, $3, $4, $5, $6, $7)
                           ON CONFLICT (item_id, monitor, monitor_reference) WHERE monitor IS NOT NULL
                           DO NOTHING"#,
                        item,
                        signature_uuid,
                        signature_version,
                        user,
                        comment,
                        monitor,
                        reference,
                    )
                    .execute(tx.conn())
                    .await?
                    .rows_affected();
                    if written == 0 {
                        return Ok(Audited::unchanged((item, false)));
                    }
                    sqlx::query!(
                        "UPDATE tuning.items SET last_requested_at = clock_timestamp() WHERE id = $1",
                        item,
                    )
                    .execute(tx.conn())
                    .await?;
                    let change = Change::added(
                        Target::tuning_items(&[item]),
                        &MonitorRequested { signature_uuid, monitor, reference },
                    )?;
                    Ok(Audited::changed((item, true), change))
                })
            })
            .await?;
        if created {
            tracing::info!(
                %actor,
                signature_uuid,
                monitor,
                monitor_reference = reference,
                tuning_item_id = item,
                "a monitor requested signature tuning"
            );
        }
        Ok((item, created))
    }

    /// The signatures on an alert, each described by its first detection, with its newest tuning item:
    /// what the alert page's disposition dialog lists (ace3's `signature_tuning_context` and
    /// `alert_tuning_status`). It needs `alert:read`, not `signature:read`: they're signatures on an alert
    /// the analyst is looking at. The statuses are two statements whatever the number of signatures.
    pub async fn alert_signature_tuning(
        &self,
        actor: &Actor,
        root: Uuid,
    ) -> Result<Vec<AlertSignature>, ServiceError> {
        let (_, fp) = self.disposition_classes().lists();
        let fp = &fp;
        let caller = acting_user(actor).map(|user| user.0);
        self.gate
            .read(actor, "alert_signature_tuning", &ALERT_READ, &|tx| {
                Box::pin(async move {
                    let signatures = sqlx::query!(
                        r#"SELECT s.signature_uuid AS "signature_uuid!", s.signature_family,
                                  s.description AS "description!"
                           FROM (SELECT DISTINCT ON (d.signature_uuid) d.signature_uuid,
                                        d.signature_family, d.description, d.id
                                 -- what a request write takes: no uuid empty or over ace3's 36 characters
                                 FROM analysis.detections d
                                 WHERE d.root_id = $1 AND length(d.signature_uuid) BETWEEN 1 AND 36
                                 ORDER BY d.signature_uuid, d.id) s
                           ORDER BY s.id"#,
                        root,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    if signatures.is_empty() {
                        return Ok(Vec::new());
                    }
                    let uuids: Vec<String> = signatures
                        .iter()
                        .map(|s| s.signature_uuid.clone())
                        .collect();
                    let may_write = holds(tx.conn(), actor, &ALERT_WRITE).await?;
                    let may_withdraw_any = holds(tx.conn(), actor, &SIGNATURE_TUNE).await?;
                    let mut statuses = alert_statuses(tx.conn(), root, &uuids, fp, |requester| {
                        may_write && may_withdraw(requester, caller, may_withdraw_any)
                    })
                    .await?;
                    Ok(signatures
                        .into_iter()
                        .map(|s| AlertSignature {
                            status: statuses.remove(&s.signature_uuid),
                            signature_uuid: s.signature_uuid,
                            family: s.signature_family,
                            description: s.description,
                        })
                        .collect())
                })
            })
            .await
    }

    /// A page of the queue's items after where `cursor` left off: by id, or by (`updated_at`, id) with
    /// `changed_since`. It needs `signature:read`.
    pub async fn signature_tuning_items(
        &self,
        actor: &Actor,
        query: &TuningQuery,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<TuningItemPage, ServiceError> {
        let limit = page_limit(limit, MAX_TUNING_ITEMS_PAGE)?;
        let by_update = query.changed_since.is_some();
        let after = &after(cursor, by_update)?;
        let p = &params(query)?;
        let (_, fp) = self.disposition_classes().lists();
        let fp = &fp;
        let (changed_since, settle) = (query.changed_since, self.feed_settle_seconds());
        self.gate
            .read(actor, "signature_tuning_items", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    let mut rows =
                        list(tx.conn(), p, fp, changed_since, after, limit + 1, settle).await?;
                    let next_cursor = if rows.len() as i64 > limit {
                        rows.truncate(limit as usize);
                        rows.last()
                            .map(|last| FeedCursor::encode(by_update, last.updated_at, last.id))
                    } else {
                        None
                    };
                    Ok(TuningItemPage {
                        items: with_counts(tx.conn(), rows, fp).await?,
                        next_cursor,
                    })
                })
            })
            .await
    }

    /// How many items `query` matches, counting up to `max` + 1, for an export to refuse one too large
    /// before it starts. It needs `signature:read`.
    pub async fn signature_tuning_item_count(
        &self,
        actor: &Actor,
        query: &TuningQuery,
        max: i64,
    ) -> Result<i64, ServiceError> {
        let p = &params(query)?;
        let (_, fp) = self.disposition_classes().lists();
        let fp = &fp;
        let (changed_since, settle) = (query.changed_since, self.feed_settle_seconds());
        let start = &After {
            id: None,
            updated_at: None,
        };
        self.gate
            .read(
                actor,
                "signature_tuning_item_count",
                &SIGNATURE_READ,
                &|tx| {
                    Box::pin(async move {
                        let rows = list(
                            tx.conn(),
                            p,
                            fp,
                            changed_since,
                            start,
                            max.saturating_add(1),
                            settle,
                        )
                        .await?;
                        Ok(rows.len() as i64)
                    })
                },
            )
            .await
    }

    /// One item, or `NotFound`. It needs `signature:read`.
    pub async fn signature_tuning_item(
        &self,
        actor: &Actor,
        id: i64,
    ) -> Result<TuningItem, ServiceError> {
        let (_, fp) = self.disposition_classes().lists();
        let fp = &fp;
        self.gate
            .read(actor, "signature_tuning_item", &SIGNATURE_READ, &|tx| {
                Box::pin(async move { item_by_id(tx.conn(), id, fp).await })
            })
            .await
    }

    /// A page of an item's requests by id after `cursor`, each with whether it's live and whether the
    /// reader may withdraw it: they hold `alert:write`, the item is active, and they made it or hold
    /// `signature:tune`. It needs `signature:read`, and `alert:read`, since the requests are alerts'. An
    /// unknown item is `NotFound`.
    pub async fn signature_tuning_requests(
        &self,
        actor: &Actor,
        item: i64,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<TuningRequestPage, ServiceError> {
        let limit = page_limit(limit, MAX_TUNING_REQUESTS_PAGE)?;
        let after = cursor
            .map(|text| FeedCursor::decode(text, false))
            .transpose()?
            .map(|c| c.id);
        let (_, fp) = self.disposition_classes().lists();
        let fp = &fp;
        let caller = acting_user(actor).map(|user| user.0);
        self.gate
            .read(actor, "signature_tuning_requests", &SIGNATURE_READ, &|tx| {
                Box::pin(async move {
                    require(tx.conn(), actor, &ALERT_READ, "signature_tuning_requests").await?;
                    let state =
                        sqlx::query_scalar!("SELECT state FROM tuning.items WHERE id = $1", item)
                            .fetch_optional(tx.conn())
                            .await?
                            .ok_or_else(|| no_item(item))?;
                    let active = state_of(&state)?.is_active();
                    let may_write = holds(tx.conn(), actor, &ALERT_WRITE).await?;
                    let may_withdraw_any = holds(tx.conn(), actor, &SIGNATURE_TUNE).await?;
                    let mut rows = sqlx::query!(
                        r#"SELECT q.id, q.root_id, q.monitor, q.monitor_reference, q.signature_version,
                                  q.user_id, u.username::text AS "username?", q.requested_at, q.comment,
                                  (q.monitor IS NOT NULL OR COALESCE(r.disposition = ANY ($3), false))
                                      AS "live!"
                           FROM tuning.requests q
                           LEFT JOIN analysis.roots r ON r.id = q.root_id
                           LEFT JOIN service.users u ON u.id = q.user_id
                           WHERE q.item_id = $1 AND ($2::bigint IS NULL OR q.id > $2)
                           ORDER BY q.id
                           LIMIT $4"#,
                        item,
                        after,
                        fp,
                        limit + 1,
                    )
                    .fetch_all(tx.conn())
                    .await?;
                    let next_cursor = if rows.len() as i64 > limit {
                        rows.truncate(limit as usize);
                        rows.last()
                            .map(|last| FeedCursor::encode(false, last.requested_at, last.id))
                    } else {
                        None
                    };
                    Ok(TuningRequestPage {
                        requests: rows
                            .into_iter()
                            .map(|row| TuningRequest {
                                id: row.id,
                                alert: row.root_id,
                                monitor: row.monitor,
                                monitor_reference: row.monitor_reference,
                                signature_version: row.signature_version,
                                requested_by: row.username,
                                requested_at: row.requested_at,
                                comment: row.comment,
                                live: row.live,
                                can_withdraw: may_write
                                    && active
                                    && may_withdraw(row.user_id, caller, may_withdraw_any),
                            })
                            .collect(),
                        next_cursor,
                    })
                })
            })
            .await
    }

    /// Moves an item to `state` (ace3's `change_state`). It needs `signature:tune`. A comment goes only
    /// with tuned or declined, a version only with tuned, else `InvalidRequest`; a transition the item's
    /// state doesn't allow is `Conflict`, and an unknown item `NotFound`. Closing records when, by whom,
    /// the version and the comment.
    pub async fn set_signature_tuning_state(
        &self,
        actor: &Actor,
        item: i64,
        state: TuningState,
        comment: Option<&str>,
        version: Option<&str>,
    ) -> Result<TuningItem, ServiceError> {
        let comment = comment
            .map(normalize_comment)
            .filter(|text| !text.is_empty());
        let closing = matches!(state, TuningState::Tuned | TuningState::Declined);
        if comment.is_some() && !closing {
            return Err(ServiceError::InvalidRequest(format!(
                "a comment is recorded only when an item is closed, not when it becomes {state}"
            )));
        }
        if version.is_some() && state != TuningState::Tuned {
            return Err(ServiceError::InvalidRequest(
                "a version is recorded only when an item is tuned".to_owned(),
            ));
        }
        if comment
            .as_ref()
            .is_some_and(|text| text.chars().count() > MAX_RESOLUTION_COMMENT)
        {
            return Err(ServiceError::InvalidRequest(format!(
                "a comment is at most {MAX_RESOLUTION_COMMENT} characters"
            )));
        }
        if version.is_some_and(|text| text.chars().count() > MAX_RESOLUTION_VERSION) {
            return Err(ServiceError::InvalidRequest(format!(
                "a version is at most {MAX_RESOLUTION_VERSION} characters"
            )));
        }
        let (_, fp) = self.disposition_classes().lists();
        let (fp, comment) = (&fp, comment.as_deref());
        let user = acting_user(actor).map(|user| user.0);
        let (changed, from) = self
            .gate
            .write(
                actor,
                "set_signature_tuning_state",
                &SIGNATURE_TUNE,
                &|tx| {
                    Box::pin(async move {
                        let found = sqlx::query!(
                        "SELECT state, signature_uuid FROM tuning.items WHERE id = $1 FOR UPDATE",
                        item,
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .ok_or_else(|| no_item(item))?;
                        let from = state_of(&found.state)?;
                        if !from.may_become(state) {
                            return Err(ServiceError::Conflict(format!(
                                "signature tuning item {item} is {from} and can't become {state}"
                            )));
                        }
                        sqlx::query!(
                            "UPDATE tuning.items
                         SET state = $2,
                             closed_at = CASE WHEN $3 THEN now() END,
                             closed_by_user_id = CASE WHEN $3 THEN $4::uuid END,
                             resolution_version = $5, resolution_comment = $6
                         WHERE id = $1",
                            item,
                            state.as_str(),
                            closing,
                            user,
                            version,
                            comment,
                        )
                        .execute(tx.conn())
                        .await?;
                        let changed = item_by_id(tx.conn(), item, fp).await?;
                        let change = Change::updated(
                            Target::tuning_item(item),
                            &ItemState {
                                state: from,
                                resolution_version: None,
                                resolution_comment: None,
                            },
                            &ItemState {
                                state,
                                resolution_version: version,
                                resolution_comment: comment,
                            },
                        )?
                        .details(&OfSignature {
                            signature_uuid: &found.signature_uuid,
                        })?;
                        Ok(Audited::changed((changed, from), change))
                    })
                },
            )
            .await?;
        tracing::info!(
            tuning_item_id = item,
            signature_uuid = %changed.signature_uuid,
            old_state = %from,
            new_state = %state,
            resolution_version = version,
            "changed a signature tuning item's state"
        );
        Ok(changed)
    }

    /// Withdraws one request (ace3's `withdraw_request`), and returns its item as it is after. It needs
    /// `alert:write`; the requester may withdraw their own, and a holder of `signature:tune` anyone's, else
    /// `Forbidden`. An unknown request is `NotFound`, and one on a closed item `Conflict`. The last request
    /// withdrawn declines its item.
    pub async fn withdraw_signature_tuning_request(
        &self,
        actor: &Actor,
        request: i64,
    ) -> Result<(TuningItem, Withdrawal), ServiceError> {
        let (_, fp) = self.disposition_classes().lists();
        let fp = &fp;
        let caller = acting_user(actor).map(|user| user.0);
        let (item, withdrawal) = self
            .gate
            .write(actor, "withdraw_signature_tuning_request", &ALERT_WRITE, &|tx| {
                Box::pin(async move {
                    let item_id = sqlx::query_scalar!(
                        "SELECT item_id FROM tuning.requests WHERE id = $1",
                        request
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .ok_or_else(|| no_request(request))?;
                    // the item's lock first, as a request write takes it
                    let state = sqlx::query_scalar!(
                        "SELECT state FROM tuning.items WHERE id = $1 FOR UPDATE",
                        item_id
                    )
                    .fetch_one(tx.conn())
                    .await?;
                    // read again under the lock: another writer may have withdrawn it first
                    let row = sqlx::query!(
                        "SELECT root_id, signature_uuid, signature_version, user_id, requested_at, comment
                         FROM tuning.requests WHERE id = $1 FOR UPDATE",
                        request,
                    )
                    .fetch_optional(tx.conn())
                    .await?
                    .ok_or_else(|| no_request(request))?;
                    let may_withdraw_any = holds(tx.conn(), actor, &SIGNATURE_TUNE).await?;
                    if !may_withdraw(row.user_id, caller, may_withdraw_any) {
                        return Err(ServiceError::Forbidden(format!(
                            "signature tuning request {request} is another analyst's"
                        )));
                    }
                    let state = state_of(&state)?;
                    if !state.is_active() {
                        return Err(ServiceError::Conflict(format!(
                            "signature tuning item {item_id} is {state}; its requests are its history"
                        )));
                    }
                    sqlx::query!("DELETE FROM tuning.requests WHERE id = $1", request)
                        .execute(tx.conn())
                        .await?;
                    let remaining = sqlx::query_scalar!(
                        r#"SELECT count(*) AS "count!" FROM tuning.requests WHERE item_id = $1"#,
                        item_id
                    )
                    .fetch_one(tx.conn())
                    .await?;
                    let closed = remaining == 0;
                    if closed {
                        sqlx::query!(
                            "UPDATE tuning.items
                             SET state = 'declined', closed_at = now(), closed_by_user_id = $2,
                                 resolution_comment = $3
                             WHERE id = $1",
                            item_id,
                            caller,
                            ALL_REQUESTS_WITHDRAWN,
                        )
                        .execute(tx.conn())
                        .await?;
                    } else {
                        // deleting a request changes no column of the item, so a changed_since pull
                        // would miss it
                        sqlx::query!(
                            "UPDATE tuning.items SET updated_at = clock_timestamp() WHERE id = $1",
                            item_id
                        )
                        .execute(tx.conn())
                        .await?;
                    }
                    let item = item_by_id(tx.conn(), item_id, fp).await?;
                    let change = Change::removed(
                        Target::tuning_request(request),
                        &Withdrawn {
                            item: item_id,
                            alert: row.root_id,
                            signature_uuid: &row.signature_uuid,
                            signature_version: row.signature_version.as_deref(),
                            requester: row.user_id,
                            requested_at: row.requested_at,
                            comment: row.comment.as_deref(),
                            item_declined: closed,
                        },
                    )?;
                    let withdrawal = Withdrawal {
                        request,
                        item: item_id,
                        alert: row.root_id,
                        signature_uuid: row.signature_uuid,
                        requester: row.user_id,
                        closed,
                    };
                    Ok(Audited::changed((item, withdrawal), change))
                })
            })
            .await?;
        tracing::info!(
            %actor,
            tuning_request_id = request,
            tuning_item_id = withdrawal.item,
            alert_uuid = withdrawal.alert.map(tracing::field::display),
            signature_uuid = %withdrawal.signature_uuid,
            requester_user_id = ?withdrawal.requester,
            item_closed = withdrawal.closed,
            "withdrew a signature tuning request"
        );
        Ok((item, withdrawal))
    }
}

/// The newest item of each of `signatures` that has one, keyed by signature, in two statements: the
/// newest by primary key, since a signature has one active item at a time and a new one opens only after
/// the last closed; then the active items' live counts and this alert's request. `withdrawable` says
/// whether the reader may withdraw a request by its requester.
async fn alert_statuses(
    conn: &mut sqlx::PgConnection,
    root: Uuid,
    signatures: &[String],
    fp: &[String],
    withdrawable: impl Fn(Option<Uuid>) -> bool,
) -> Result<HashMap<String, AlertTuningStatus>, ServiceError> {
    let items = sqlx::query!(
        r#"SELECT i.id, i.signature_uuid, i.state, i.opened_at, i.closed_at, i.resolution_comment
           FROM tuning.items i
           JOIN (SELECT max(id) AS id FROM tuning.items WHERE signature_uuid = ANY ($1)
                 GROUP BY signature_uuid) n ON n.id = i.id"#,
        signatures,
    )
    .fetch_all(&mut *conn)
    .await?;
    let mut states = Vec::with_capacity(items.len());
    for item in &items {
        states.push(state_of(&item.state)?);
    }
    let active: Vec<i64> = items
        .iter()
        .zip(&states)
        .filter(|(_, state)| state.is_active())
        .map(|(item, _)| item.id)
        .collect();
    // each active item's live requests and this alert's own, which the unique (item, alert, signature)
    // makes at most one
    let mut by_item: HashMap<i64, (i64, Option<i64>, Option<Uuid>)> = HashMap::new();
    if !active.is_empty() {
        for row in sqlx::query!(
            r#"SELECT q.item_id,
                      count(*) FILTER (WHERE q.monitor IS NOT NULL OR r.disposition = ANY ($3)) AS "live!",
                      max(q.id) FILTER (WHERE q.root_id = $2) AS request,
                      (array_agg(q.user_id) FILTER (WHERE q.root_id = $2))[1] AS "user_id?: Uuid"
               FROM tuning.requests q LEFT JOIN analysis.roots r ON r.id = q.root_id
               WHERE q.item_id = ANY ($1)
               GROUP BY q.item_id"#,
            &active,
            root,
            fp,
        )
        .fetch_all(&mut *conn)
        .await?
        {
            by_item.insert(row.item_id, (row.live, row.request, row.user_id));
        }
    }
    Ok(items
        .into_iter()
        .zip(states)
        .map(|(item, state)| {
            let status = if state.is_active() {
                // no row for an active item whose requests went with their deleted alerts
                let (live, request, requester) =
                    by_item.get(&item.id).copied().unwrap_or((0, None, None));
                AlertTuningStatus {
                    item: item.id,
                    state,
                    opened_at: item.opened_at,
                    live_requests: live,
                    closed_at: None,
                    resolution_comment: None,
                    request,
                    can_withdraw: request.is_some() && withdrawable(requester),
                }
            } else {
                AlertTuningStatus {
                    item: item.id,
                    state,
                    opened_at: item.opened_at,
                    live_requests: 0,
                    closed_at: item.closed_at,
                    resolution_comment: item.resolution_comment,
                    request: None,
                    can_withdraw: false,
                }
            };
            (item.signature_uuid, status)
        })
        .collect())
}
