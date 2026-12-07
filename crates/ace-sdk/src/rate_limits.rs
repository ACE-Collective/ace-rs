//! A vendor's rate limit shared by every pool and node (PLAN.md decision 80): ace3's
//! `saq/rate_limit.py`, kept by the core in Postgres where ace3 keeps it in Redis, since a worker
//! holds no database credentials. A vendor's limit is per customer, and its module runs in every
//! lookup pool at once, so a limiter in one process can't keep it.
//!
//! A lookup declares the names of the limits it takes slots of in `Module::RATE_LIMITS`, and asks
//! with `TaskContext::take_slot`, which answers at once: a slot, or how long until one frees. When
//! the vendor refuses a call for its rate limit anyway, `TaskContext::pause_rate_limit` holds back
//! every process's slots of that name for the time it asked. Neither waits, so a module with no
//! slot delays its task rather than holding its pool's slot:
//!
//! ```text
//! const SEARCH: RateLimit = RateLimit {
//!     name: "acme:search", limit: 4, window: Duration::from_secs(60), fail_open: false,
//! };
//! const RATE_LIMITS: &'static [&'static str] = &[SEARCH.name];
//!
//! if let Slot::Wait(wait) = ctx.take_slot(&SEARCH).await? {
//!     return Ok(Outcome::Delay(Delay::new(wait, Duration::from_secs(3600))));
//! }
//! let response = client.post(...).await?;
//! if response.status() == 429 {
//!     let pause = retry_after.clamp(Duration::from_secs(1), Duration::from_secs(240));
//!     ctx.pause_rate_limit(SEARCH.name, pause).await;
//!     return Ok(Outcome::Delay(Delay::new(pause, Duration::from_secs(3600))));
//! }
//! ```
//!
//! Only a lookup's task leased through the lease API can take a slot or pause a limit: a parser has
//! no channel back while it runs, and a remediation probe or file collector has no way to ask, so a
//! probe's calls to the same vendor aren't counted against the limit.
//!
//! Both go to the core as reads of the lease API (`crates/ace-core/src/reads.md`, *Rate limits*),
//! which time the window and the pause by the database's clock, as ace3's by Redis's. They are reads
//! rather than writes because they must act while the task runs, where a write lands with its end.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The read that takes a slot.
pub const SLOT_READ: &str = "rate-limit-slot";
/// The read that pauses a limit.
pub const PAUSE_READ: &str = "rate-limit-pause";

/// The most calls a limit allows in its window: each is a timestamp in the limit's row.
pub const MAX_LIMIT: u32 = 1000;
/// The longest window a limit may count over.
pub const MAX_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// The longest pause the core takes, so a vendor's `Retry-After` gone wrong can't hold every process
/// back for longer. A module caps it lower: a site's vendor at 240 seconds, as ace3's callers do.
/// `TaskContext::pause_rate_limit` takes a longer one as this.
pub const MAX_PAUSE: Duration = Duration::from_secs(24 * 3600);
/// The shortest pause or wait. `TaskContext::pause_rate_limit` sends no shorter pause: the core
/// refuses one of 0, so a `Retry-After: 0` pauses everyone this long rather than no one. A refused
/// take waits at least this long, since a take straight after would be refused again.
pub const MIN_PAUSE: Duration = Duration::from_millis(1);

/// One limit: `limit` calls named `name` in any `window`, counted across every process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// The limit's name, which every module sharing it uses, such as `<vendor>:<endpoint>`: 1 to 64
    /// of a-z, 0-9, `_`, `.`, `:` and `-`, starting with a letter or digit.
    pub name: &'static str,
    pub limit: u32,
    pub window: Duration,
    /// What a take answers when the core can't be reached, ace3's `fail_open`: true lets the call go
    /// ahead, for a vendor whose own limit still holds and answers with a 429; false waits a window.
    pub fail_open: bool,
}

/// The answer to a take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Make the call.
    Taken,
    /// Make no call, and ask again after this long: when a slot frees or the limit's pause ends.
    ///
    /// Every take refused until then is told the same time, as ace3's are, so a backlog comes back
    /// at once: a limit's worth take a slot and the rest are refused again. A backlog of N tasks
    /// against a limit of L a window so costs about N²/2L takes, each one short lock of the
    /// limit's row. Jitter on the wait doesn't lower that, since the slots still free a limit's
    /// worth at a time, and it delays every refused task by part of a window, so ace-rs adds none,
    /// as ace3 doesn't. Nor does the core give each take a later turn: a turn held for a task
    /// that never comes back holds every task behind it (PLAN.md decision 80).
    Wait(Duration),
}

/// `rate-limit-slot`'s request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotRequest {
    pub name: String,
    pub limit: u32,
    pub window_seconds: f64,
}

/// `rate-limit-slot`'s answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotAnswer {
    pub taken: bool,
    /// 0 when `taken`; else more than 0.
    pub wait_seconds: f64,
}

/// `rate-limit-pause`'s request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseRequest {
    pub name: String,
    pub pause_seconds: f64,
}

/// `rate-limit-pause`'s answer: when the pause ends, by the database's clock.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PauseAnswer {
    pub paused_until: DateTime<Utc>,
}

/// Why a name isn't a limit's, or None.
pub fn check_name(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest_ok =
        bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:-".contains(&b));
    if first_ok && rest_ok && name.len() <= 64 {
        Ok(())
    } else {
        Err(format!(
            "the rate limit name {name:?} isn't 1 to 64 of a-z, 0-9, _, ., : and -"
        ))
    }
}

/// `seconds` as a duration of more than 0 and at most `max`, or why not.
fn bounded(what: &str, seconds: f64, max: Duration) -> Result<Duration, String> {
    if seconds.is_finite() && seconds > 0.0 && seconds <= max.as_secs_f64() {
        Ok(Duration::from_secs_f64(seconds))
    } else {
        Err(format!(
            "a {what} of {seconds} seconds isn't more than 0 and at most {}",
            max.as_secs()
        ))
    }
}

impl SlotRequest {
    pub fn of(limit: &RateLimit) -> Self {
        SlotRequest {
            name: limit.name.to_owned(),
            limit: limit.limit,
            window_seconds: limit.window.as_secs_f64(),
        }
    }

    /// The window, once the request is one the core takes.
    pub fn check(&self) -> Result<Duration, String> {
        check_name(&self.name)?;
        if !(1..=MAX_LIMIT).contains(&self.limit) {
            return Err(format!(
                "a limit of {} calls isn't 1 to {MAX_LIMIT}",
                self.limit
            ));
        }
        bounded("window", self.window_seconds, MAX_WINDOW)
    }
}

impl PauseRequest {
    /// The pause, once the request is one the core takes.
    pub fn check(&self) -> Result<Duration, String> {
        check_name(&self.name)?;
        bounded("pause", self.pause_seconds, MAX_PAUSE)
    }
}

impl SlotAnswer {
    pub fn slot(&self) -> Slot {
        if self.taken {
            Slot::Taken
        } else {
            // a wait the core rounded to 0 still waits
            Slot::Wait(
                Duration::try_from_secs_f64(self.wait_seconds)
                    .unwrap_or_default()
                    .max(MIN_PAUSE),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_what_the_table_s_check_allows() {
        for name in ["acme:search", "a", "v1.search_x-y", &"a".repeat(64)] {
            assert_eq!(check_name(name), Ok(()), "{name}");
        }
        for name in ["", "Acme", ":search", "a b", "a/b", &"a".repeat(65), "é"] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn a_refusal_waits_at_least_the_shortest_wait() {
        let refused = |wait_seconds| {
            SlotAnswer {
                taken: false,
                wait_seconds,
            }
            .slot()
        };
        assert_eq!(refused(0.0), Slot::Wait(MIN_PAUSE));
        assert_eq!(refused(-1.0), Slot::Wait(MIN_PAUSE));
        assert_eq!(refused(2.5), Slot::Wait(Duration::from_millis(2500)));
    }

    #[test]
    fn a_request_that_allows_no_call_or_never_ends_is_refused() {
        let ok = SlotRequest {
            name: "acme:search".to_owned(),
            limit: 4,
            window_seconds: 60.0,
        };
        assert_eq!(ok.check(), Ok(Duration::from_secs(60)));
        for (limit, window) in [(0, 60.0), (1001, 60.0), (4, 0.0), (4, -1.0), (4, f64::NAN)] {
            let request = SlotRequest {
                limit,
                window_seconds: window,
                ..ok.clone()
            };
            assert!(request.check().is_err(), "{limit} {window}");
        }
        for seconds in [0.0, -1.0, f64::INFINITY, f64::NAN, 86_401.0] {
            let request = PauseRequest {
                name: "acme:search".to_owned(),
                pause_seconds: seconds,
            };
            assert!(request.check().is_err(), "{seconds}");
        }
    }
}
