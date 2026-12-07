//! A vendor's rate limit shared by every pool and node (PLAN.md decision 80): ace3's
//! `saq/rate_limit.py` (ed21a36c, 89657691), on Postgres where ace3 keeps it in Redis. A lookup
//! reaches it through the lease API's `rate-limit-slot` and `rate-limit-pause` reads (`reads.md`,
//! *Rate limits*), for the names its module declares (`Module::RATE_LIMITS`), and `ace_sdk::rate_limits`
//! says how a module uses it.
//!
//! A limit is one row of `queue.rate_limits` (migration 0099): the times of the calls still in its
//! window, and a pause. A take makes the row if it's the first of its name, locks it, reads which
//! calls are still in the window and whether the limit is paused, and, when a slot is free, writes
//! the calls back with its own. That is the row's lock for three short statements, held by no one
//! between calls, so two takers can't both have the last slot. Every time is the database's `now()`,
//! as ace3's are Redis's `TIME`, so processes whose clocks differ share one window. The row keeps
//! only the calls still in the window, at most the limit, so it doesn't grow with the calls.
//!
//! A refused take writes nothing, and is told when a slot frees or the pause ends, as ace3's is: the
//! same time for every take refused until then. Spreading their retries is the caller's job
//! (`ace_sdk::rate_limits::Slot::Wait`). Staggered turns, each refused take told a later time than
//! the last, were tried and dropped: a turn given to a task that never comes back holds the line
//! for every task behind it (PLAN.md decision 80).
//!
//! The remediation probes' pause (`queue.action_pauses`, migration 0098, `crate::actions`) is
//! another table: the core reads that one in its claim of a handler's actions, by the action's kind
//! and handler, and moves it only later; this one a module asks for by a name of its own while its
//! task runs, and its latest pause holds, as ace3's.

use std::time::Duration;

use ace_sdk::rate_limits::{MIN_PAUSE, Slot};
use chrono::{DateTime, Utc};

use crate::reads::{ReadFailure, parse};
use crate::{Db, DbError};

/// Who asked, for the log.
#[derive(Debug, Clone, Copy)]
pub struct Asker<'a> {
    pub module: &'a str,
    pub task: i64,
    /// `<pool>/<worker>`, or `replay` for a replayed task.
    pub worker: &'a str,
}

/// Takes one of the `limit` calls `name` allows in any `window`, or says how long until one frees
/// or the limit's pause ends.
pub async fn take_slot(
    db: &Db,
    name: &str,
    limit: u32,
    window: Duration,
    asker: Asker<'_>,
) -> Result<Slot, DbError> {
    let mut tx = db.begin().await?;
    // a take of a name still being made waits for that insert to end, then does nothing; the
    // select's own snapshot, taken after, sees the row
    sqlx::query!(
        "INSERT INTO queue.rate_limits (name) VALUES ($1) ON CONFLICT (name) DO NOTHING",
        name,
    )
    .execute(tx.conn())
    .await?;
    // the wait for the row's lock is bounded by the connection's statement timeout; another take
    // holds it for its select and, when it takes a slot, an update
    let row = sqlx::query!(
        r#"SELECT ARRAY(SELECT t FROM unnest(taken) t
                        WHERE t > now() - make_interval(secs => $2)
                        ORDER BY t) AS "live!",
                  paused_until, now() AS "now!"
           FROM queue.rate_limits WHERE name = $1
           FOR UPDATE"#,
        name,
        window.as_secs_f64(),
    )
    .fetch_one(tx.conn())
    .await?;
    let (live, now) = (row.live, row.now);
    let paused = row.paused_until.filter(|until| *until > now);
    let window_delta = window_delta(window);
    let free_at = match paused {
        Some(until) => Some(until),
        None if live.len() < limit as usize => None,
        // a limit lowered since the row's calls were taken has more of them than it allows: a slot
        // frees once all but limit - 1 have left the window. A limit of 0 allows no call, which the
        // read refuses before this; here it waits a window rather than index past the calls
        None => Some(
            live.get(live.len() - limit as usize)
                .copied()
                .unwrap_or(now)
                + window_delta,
        ),
    };
    let slot = match free_at {
        None => {
            sqlx::query!(
                "UPDATE queue.rate_limits SET taken = array_append($2::timestamptz[], now())
                 WHERE name = $1",
                name,
                &live,
            )
            .execute(tx.conn())
            .await?;
            Slot::Taken
        }
        Some(free_at) => Slot::Wait((free_at - now).to_std().unwrap_or_default().max(MIN_PAUSE)),
    };
    // a refusal writes nothing the commit keeps but the lock's release
    tx.commit().await?;
    match slot {
        Slot::Taken => tracing::debug!(
            rate_limit = name,
            module = asker.module,
            task = asker.task,
            worker = asker.worker,
            in_window = live.len() + 1,
            limit,
            "took a slot of rate limit {name}"
        ),
        Slot::Wait(wait) => tracing::debug!(
            rate_limit = name,
            module = asker.module,
            task = asker.task,
            worker = asker.worker,
            wait_seconds = wait.as_secs_f64(),
            paused = paused.is_some(),
            limit,
            "no slot of rate limit {name} for {:.1} seconds",
            wait.as_secs_f64()
        ),
    }
    Ok(slot)
}

/// Holds back every take of `name` until `pause` from now, and returns when that is. The latest
/// pause holds, as ace3's: a vendor's newest `Retry-After` is what it asks now.
pub async fn pause(
    db: &Db,
    name: &str,
    pause: Duration,
    asker: Asker<'_>,
) -> Result<DateTime<Utc>, DbError> {
    let until = sqlx::query_scalar!(
        r#"INSERT INTO queue.rate_limits (name, paused_until)
           VALUES ($1, now() + make_interval(secs => $2))
           ON CONFLICT (name) DO UPDATE SET paused_until = EXCLUDED.paused_until
           RETURNING paused_until AS "paused_until!""#,
        name,
        pause.as_secs_f64(),
    )
    .fetch_one(db.pool())
    .await?;
    tracing::info!(
        rate_limit = name,
        %until,
        pause_seconds = pause.as_secs_f64(),
        module = asker.module,
        task = asker.task,
        worker = asker.worker,
        "rate limit {name} paused for {:.0} seconds, until {until}, by {} for its vendor",
        pause.as_secs_f64(),
        asker.module
    );
    Ok(until)
}

/// Answers a rate limit's read (`ace_sdk::rate_limits::SLOT_READ` or `PAUSE_READ`) for `task`, whose
/// module declares the limits `declared`: 400 for a request that doesn't read or allows no call, 403
/// for a limit the module doesn't declare, 503 when the database fails.
pub async fn answer(
    db: &Db,
    declared: &[&str],
    task: &crate::queue::Task,
    read: &str,
    request: serde_json::Value,
    worker: &str,
) -> Result<serde_json::Value, ReadFailure> {
    use ace_sdk::rate_limits::{PauseAnswer, PauseRequest, SlotAnswer, SlotRequest};
    let asker = Asker {
        module: &task.module,
        task: task.id.0,
        worker,
    };
    let forbidden = |name: &str| {
        ReadFailure::Forbidden(format!(
            "{} doesn't declare the rate limit {name}",
            task.module
        ))
    };
    let answer = if read == ace_sdk::rate_limits::SLOT_READ {
        let request: SlotRequest = parse(request)?;
        let window = request.check().map_err(ReadFailure::BadRequest)?;
        if !declared.contains(&request.name.as_str()) {
            return Err(forbidden(&request.name));
        }
        let slot = take_slot(db, &request.name, request.limit, window, asker).await?;
        serde_json::to_value(match slot {
            Slot::Taken => SlotAnswer {
                taken: true,
                wait_seconds: 0.0,
            },
            Slot::Wait(wait) => SlotAnswer {
                taken: false,
                wait_seconds: wait.as_secs_f64(),
            },
        })
    } else {
        let request: PauseRequest = parse(request)?;
        let seconds = request.check().map_err(ReadFailure::BadRequest)?;
        if !declared.contains(&request.name.as_str()) {
            return Err(forbidden(&request.name));
        }
        let paused_until = pause(db, &request.name, seconds, asker).await?;
        serde_json::to_value(PauseAnswer { paused_until })
    };
    answer.map_err(|e| ReadFailure::Unavailable(format!("the answer doesn't serialize: {e}")))
}

fn window_delta(window: Duration) -> chrono::TimeDelta {
    // a window is at most a day (`ace_sdk::rate_limits::MAX_WINDOW`), which a TimeDelta holds
    chrono::TimeDelta::from_std(window).unwrap_or(chrono::TimeDelta::MAX)
}
