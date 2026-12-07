//! A vendor's rate limit shared by every process (PLAN.md decision 80, `ace_core::rate_limits`):
//! ace3's `saq/rate_limit.py` and its tests (ed21a36c, 89657691), on the database's clock.
//!
//! A test that the window slides moves the calls' times back in the row rather than waiting. A wait
//! the core answers is a time remaining, measured from the database's `now()` at the take: it is at
//! most what the row says, and at least that less the time the test measured around the statements
//! between, plus `CLOCKS`.

use std::time::{Duration, Instant};

use ace_core::Db;
use ace_core::rate_limits::{Asker, pause, take_slot};
use ace_core::testing::TestDb;
use ace_sdk::rate_limits::Slot;

use crate::common::until_sessions_wait;

const ASKER: Asker<'static> = Asker {
    module: "test_vendor",
    task: 7,
    worker: "lookups/w1",
};

const MINUTE: Duration = Duration::from_secs(60);

/// What the database's clock and the test's may differ by over a few statements: they are the same
/// machine's.
const CLOCKS: Duration = Duration::from_millis(50);

async fn take(db: &Db, name: &str, limit: u32, window: Duration) -> Slot {
    take_slot(db, name, limit, window, ASKER)
        .await
        .expect("takes")
}

/// The wait in `slot`, which must be one.
fn wait(slot: Slot) -> Duration {
    match slot {
        Slot::Wait(wait) => wait,
        Slot::Taken => panic!("a slot was taken where none should be"),
    }
}

/// `wait` is `expected` less at most the `elapsed` time the test measured since it set the row.
fn assert_remaining(wait: Duration, expected: Duration, elapsed: Duration) {
    assert!(wait <= expected, "{wait:?} past {expected:?}");
    assert!(
        wait + elapsed + CLOCKS >= expected,
        "{wait:?} short of {expected:?} by more than the {elapsed:?} the test took"
    );
}

async fn calls_in_row(db: &Db, name: &str) -> i32 {
    sqlx::query_scalar("SELECT cardinality(taken) FROM queue.rate_limits WHERE name = $1")
        .bind(name)
        .fetch_one(db.pool())
        .await
        .expect("reads the row")
}

/// Sets the row's calls to these ages, oldest first, by the database's clock.
async fn set_calls(db: &Db, name: &str, ages_seconds: &[f64]) {
    sqlx::query(
        "UPDATE queue.rate_limits
         SET taken = ARRAY(SELECT now() - make_interval(secs => a)
                           FROM unnest($2::float8[]) a ORDER BY a DESC)
         WHERE name = $1",
    )
    .bind(name)
    .bind(ages_seconds)
    .execute(db.pool())
    .await
    .expect("sets the calls");
}

#[tokio::test]
async fn a_limit_gives_out_its_slots_then_waits_for_the_oldest_to_leave_the_window() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    assert_eq!(take(db, "vendor", 2, MINUTE).await, Slot::Taken);
    assert_eq!(take(db, "vendor", 2, MINUTE).await, Slot::Taken);

    // the calls were taken 50 and 20 seconds ago: the oldest leaves the window in 10
    let started = Instant::now();
    set_calls(db, "vendor", &[50.0, 20.0]).await;
    let refused = wait(take(db, "vendor", 2, MINUTE).await);
    assert_remaining(refused, Duration::from_secs(10), started.elapsed());
    // a refused take adds no call
    assert_eq!(calls_in_row(db, "vendor").await, 2);

    // once it has left, a slot is free, and then the next waits on the call of 20 seconds ago
    let started = Instant::now();
    set_calls(db, "vendor", &[61.0, 20.0]).await;
    assert_eq!(take(db, "vendor", 2, MINUTE).await, Slot::Taken);
    let refused = wait(take(db, "vendor", 2, MINUTE).await);
    assert_remaining(refused, Duration::from_secs(40), started.elapsed());
    // the call that left the window left the row too
    assert_eq!(calls_in_row(db, "vendor").await, 2);
}

/// A limit lowered since its calls were taken waits until all but one less than the new limit have
/// left the window.
#[tokio::test]
async fn a_lowered_limit_waits_until_enough_calls_have_left_the_window() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    for _ in 0..3 {
        assert_eq!(take(db, "vendor", 3, MINUTE).await, Slot::Taken);
    }
    let started = Instant::now();
    set_calls(db, "vendor", &[50.0, 40.0, 30.0]).await;
    // a limit of 2 needs two of the three gone: the call of 40 seconds ago leaves in 20
    let refused = wait(take(db, "vendor", 2, MINUTE).await);
    assert_remaining(refused, Duration::from_secs(20), started.elapsed());
}

/// Takers racing for the last slots of a name whose row is still being made: each reaches the row
/// while the test's transaction holds it uncommitted, so all of them have read nothing yet when it
/// commits. Exactly as many as the limit has left get one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_takers_get_no_more_slots_than_the_limit() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    // one call in the window, so the limit of 3 has 2 left
    let mut hold = db.begin().await.expect("begins");
    sqlx::query("INSERT INTO queue.rate_limits (name, taken) VALUES ('vendor', ARRAY[now()])")
        .execute(hold.conn())
        .await
        .expect("makes the row");
    // the test database's pool has 8 connections: the hold has one, and the wait below one
    let takers: Vec<_> = (0..6)
        .map(|_| {
            let db = db.clone();
            tokio::spawn(async move { take(&db, "vendor", 3, MINUTE).await })
        })
        .collect();
    until_sessions_wait(db, 6, "a taker").await;
    hold.commit().await.expect("commits");
    let mut taken = 0;
    for taker in takers {
        // hang guard: six takes of three statements each; a minute only catches a lost lock
        let slot = tokio::time::timeout(MINUTE, taker)
            .await
            .expect("a take ends")
            .expect("the taker didn't panic");
        taken += usize::from(slot == Slot::Taken);
    }
    assert_eq!(taken, 2);
    assert_eq!(calls_in_row(db, "vendor").await, 3);
}

#[tokio::test]
async fn a_pause_holds_every_slot_back_until_it_ends_and_takes_none() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let started = Instant::now();
    pause(db, "vendor", Duration::from_secs(30), ASKER)
        .await
        .expect("pauses");
    let refused = wait(take(db, "vendor", 5, MINUTE).await);
    assert_remaining(refused, Duration::from_secs(30), started.elapsed());
    assert_eq!(calls_in_row(db, "vendor").await, 0);

    // once it has ended the whole limit is there
    sqlx::query(
        "UPDATE queue.rate_limits SET paused_until = now() - interval '1 second'
         WHERE name = 'vendor'",
    )
    .execute(db.pool())
    .await
    .expect("ends the pause");
    for _ in 0..5 {
        assert_eq!(take(db, "vendor", 5, MINUTE).await, Slot::Taken);
    }
    assert!(matches!(take(db, "vendor", 5, MINUTE).await, Slot::Wait(_)));
}

/// The latest pause holds, a shorter one too, as ace3's `test_the_latest_pause_is_the_one_that_holds`.
#[tokio::test]
async fn the_latest_pause_is_the_one_that_holds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    for (name, first, second) in [("longer-first", 90, 30), ("shorter-first", 30, 90)] {
        let started = Instant::now();
        pause(db, name, Duration::from_secs(first), ASKER)
            .await
            .expect("pauses");
        let until = pause(db, name, Duration::from_secs(second), ASKER)
            .await
            .expect("pauses");
        let refused = wait(take(db, name, 5, MINUTE).await);
        assert_remaining(refused, Duration::from_secs(second), started.elapsed());
        let stored: chrono::DateTime<chrono::Utc> =
            sqlx::query_scalar("SELECT paused_until FROM queue.rate_limits WHERE name = $1")
                .bind(name)
                .fetch_one(db.pool())
                .await
                .expect("reads the pause");
        assert_eq!(stored, until, "{name}");
    }
}

#[tokio::test]
async fn limits_are_kept_apart_by_name() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    assert_eq!(take(db, "vendor-a", 1, MINUTE).await, Slot::Taken);
    assert_eq!(take(db, "vendor-b", 1, MINUTE).await, Slot::Taken);
    pause(db, "vendor-a", Duration::from_secs(30), ASKER)
        .await
        .expect("pauses");
    assert_eq!(take(db, "vendor-b", 2, MINUTE).await, Slot::Taken);
    assert!(matches!(
        take(db, "vendor-a", 2, MINUTE).await,
        Slot::Wait(_)
    ));
}

/// A pause is logged at INFO with the limit, when it ends and who set it, in fields.
#[tokio::test]
async fn a_pause_is_logged_with_its_limit_its_end_and_who_set_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let logs = ace_testkit::LogCapture::this_thread();
    let until = pause(db, "vendor", Duration::from_secs(30), ASKER)
        .await
        .expect("pauses");
    let text = logs.text();
    let line = text
        .lines()
        .find(|line| line.contains("rate limit vendor paused"))
        .unwrap_or_else(|| panic!("no pause logged: {text}"));
    for field in [
        " INFO ",
        "rate_limit=\"vendor\"",
        &format!("until={until}"),
        "module=\"test_vendor\"",
        "task=7",
        "worker=\"lookups/w1\"",
    ] {
        assert!(line.contains(field), "{field} isn't in {line}");
    }
}

/// The transaction that last wrote the row: a take that writes nothing leaves it as it was.
async fn row_version(db: &Db, name: &str) -> String {
    sqlx::query_scalar("SELECT xmin::text FROM queue.rate_limits WHERE name = $1")
        .bind(name)
        .fetch_one(db.pool())
        .await
        .expect("reads the row")
}

/// A take refused during a pause is told the pause's end, though a slot frees before it, and so is
/// every take refused after it, as ace3's: the core doesn't spread them, and a refusal writes
/// nothing. Once the pause is over, a take is told when the next slot frees, again the same for
/// each.
#[tokio::test]
async fn a_take_refused_during_a_pause_is_told_its_end_then_when_a_slot_frees() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    for _ in 0..2 {
        assert_eq!(take(db, "vendor", 2, MINUTE).await, Slot::Taken);
    }
    // the calls leave the window in 10 and 40 seconds, and the pause ends in 30
    let started = Instant::now();
    set_calls(db, "vendor", &[50.0, 20.0]).await;
    pause(db, "vendor", Duration::from_secs(30), ASKER)
        .await
        .expect("pauses");
    let written = row_version(db, "vendor").await;
    for _ in 0..3 {
        let refused = wait(take(db, "vendor", 2, MINUTE).await);
        assert_remaining(refused, Duration::from_secs(30), started.elapsed());
    }
    assert_eq!(
        row_version(db, "vendor").await,
        written,
        "a refused take wrote the row"
    );

    let started = Instant::now();
    set_calls(db, "vendor", &[50.0, 20.0]).await;
    sqlx::query(
        "UPDATE queue.rate_limits SET paused_until = now() - interval '1 second'
         WHERE name = 'vendor'",
    )
    .execute(db.pool())
    .await
    .expect("ends the pause");
    for _ in 0..3 {
        let refused = wait(take(db, "vendor", 2, MINUTE).await);
        assert_remaining(refused, Duration::from_secs(10), started.elapsed());
    }
    assert_eq!(calls_in_row(db, "vendor").await, 2);
}
