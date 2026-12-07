//! A vendor's rate limit shared by every pool (PLAN.md decision 80) through the lease API's
//! `rate-limit-slot` and `rate-limit-pause` reads (`crates/ace-core/src/reads.md`, *Rate limits*), as a
//! lookup pool's module reaches it: ace3's `saq/rate_limit.py`, kept by the core.
//!
//! The window is the database's: a test moves the calls' times in the row rather than waiting. A wait
//! the core answers is a time remaining, at most what the row says and at least that less the time
//! the test measured since it set the row, and `CLOCKS`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::common::{self, Core};
use crate::lease_api::{
    OTHER_TOKEN, assert_refusals, lease_one, root_of, status, until_sessions_wait,
};

const SEARCH_MODULE: &str = "test_vendor_search";

/// What the database's clock and the test's may differ by over a few requests: they are the same
/// machine's.
const CLOCKS: Duration = Duration::from_millis(50);

mod vendor {
    use std::time::Duration;

    use ace_results::ObservableKind;
    use ace_sdk::example::LineStats;
    use ace_sdk::rate_limits::{RateLimit, Slot};
    use ace_sdk::{Delay, Lookup, Module, ModuleError, Outcome, TaskContext};

    /// A vendor's search: one call a minute across every process, and a pause of its `Retry-After`
    /// when it answers 429 anyway.
    pub const SEARCH: RateLimit = RateLimit {
        name: "test-vendor:search",
        limit: 1,
        window: Duration::from_secs(60),
        fail_open: false,
    };

    /// A limit the module declares by a name the core refuses, as a module's bug would.
    pub const NOT_A_NAME: &str = "Not A Name";

    /// The vendor's 429 asks for this long.
    pub const RETRY_AFTER: Duration = Duration::from_secs(120);

    /// Searches the vendor for its fqdn, which answers 429 for one starting `throttled`.
    pub struct Searches;

    impl Module for Searches {
        const NAME: &'static str = super::SEARCH_MODULE;
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const RATE_LIMITS: &'static [&'static str] = &[SEARCH.name, NOT_A_NAME];
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Searches)
        }
    }

    impl Lookup for Searches {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            if let Slot::Wait(wait) = ctx.take_slot(&SEARCH).await? {
                return Ok(Outcome::Delay(Delay::new(wait, Duration::from_secs(3600))));
            }
            if ctx.observable().value.starts_with("throttled") {
                ctx.pause_rate_limit(SEARCH.name, RETRY_AFTER).await;
                return Ok(Outcome::Delay(Delay::new(
                    RETRY_AFTER,
                    Duration::from_secs(3600),
                )));
            }
            Ok(Outcome::Skipped("searched".to_owned()))
        }
    }
}

/// A core whose test pool runs the vendor's module and archive, which declares no rate limit, and a
/// second pool, `other`, that runs the same.
async fn vendor_core() -> Core {
    let modules = [SEARCH_MODULE, "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<vendor::Searches>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config
        },
    )
    .await
}

fn slot_request(name: &str, limit: u32) -> serde_json::Value {
    serde_json::json!({"name": name, "limit": limit, "window_seconds": 60.0})
}

fn pause_request(name: &str, seconds: f64) -> serde_json::Value {
    serde_json::json!({"name": name, "pause_seconds": seconds})
}

/// `wait` is `expected` less at most the `elapsed` time the test measured since it set the row.
fn assert_remaining(wait: f64, expected: f64, elapsed: Duration) {
    assert!(wait <= expected, "{wait} past {expected}");
    assert!(
        wait + (elapsed + CLOCKS).as_secs_f64() >= expected,
        "{wait} short of {expected} by more than the {elapsed:?} the test took"
    );
}

async fn pause_left(core: &Core) -> f64 {
    sqlx::query_scalar(
        "SELECT extract(epoch FROM paused_until - now())::float8 FROM queue.rate_limits
         WHERE name = 'test-vendor:search'",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads the pause")
}

/// The reads as the contract has them: a slot while the limit has one, then the wait for the oldest
/// call to leave the window, which moving the call back frees; a pause that holds every slot back;
/// and the refusals: a limit the module doesn't declare (403), a request that allows no call or a
/// pause that never ends (400), and the contract's for every read.
#[tokio::test]
async fn a_slot_and_a_pause_go_through_the_lease_api_and_the_rest_is_refused() {
    let core = vendor_core().await;
    let fqdn = ace_results::ObservableKind::Fqdn;
    root_of(&core, fqdn, &["a.example.com"], SEARCH_MODULE).await;
    root_of(&core, fqdn, &["b.example.com"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, SEARCH_MODULE).await;
    let archive_task = lease_one(&client, "archive").await;
    let read = |request| {
        let client = client.clone();
        async move {
            client
                .read(task.id, ace_sdk::rate_limits::SLOT_READ, &request, false)
                .await
        }
    };

    let first = read(slot_request("test-vendor:search", 2)).await;
    assert_eq!(
        first.expect("answers"),
        serde_json::json!({"taken": true, "wait_seconds": 0.0})
    );
    read(slot_request("test-vendor:search", 2))
        .await
        .expect("answers");
    let started = Instant::now();
    sqlx::query(
        "UPDATE queue.rate_limits
         SET taken = ARRAY[now() - interval '50 seconds', now() - interval '20 seconds']",
    )
    .execute(core.test_db.db().pool())
    .await
    .expect("moves the calls back");
    let refused = read(slot_request("test-vendor:search", 2))
        .await
        .expect("answers");
    assert_eq!(refused["taken"], false);
    let wait = refused["wait_seconds"].as_f64().expect("a wait");
    assert_remaining(wait, 10.0, started.elapsed());
    sqlx::query("UPDATE queue.rate_limits SET taken[1] = now() - interval '61 seconds'")
        .execute(core.test_db.db().pool())
        .await
        .expect("moves the oldest out of the window");
    let freed = read(slot_request("test-vendor:search", 2)).await;
    assert_eq!(freed.expect("answers")["taken"], true);

    let started = Instant::now();
    let paused = client
        .read(
            task.id,
            ace_sdk::rate_limits::PAUSE_READ,
            &pause_request("test-vendor:search", 30.0),
            false,
        )
        .await
        .expect("answers");
    assert!(paused["paused_until"].is_string(), "{paused}");
    // the window is empty
    sqlx::query("UPDATE queue.rate_limits SET taken = '{}'")
        .execute(core.test_db.db().pool())
        .await
        .expect("empties the window");
    let held = read(slot_request("test-vendor:search", 2))
        .await
        .expect("answers");
    assert_eq!(held["taken"], false);
    assert_remaining(
        held["wait_seconds"].as_f64().expect("a wait"),
        30.0,
        started.elapsed(),
    );

    for (read_name, request, expected) in [
        (
            ace_sdk::rate_limits::SLOT_READ,
            slot_request("other-vendor:search", 2),
            403,
        ),
        (
            ace_sdk::rate_limits::PAUSE_READ,
            pause_request("other-vendor:search", 30.0),
            403,
        ),
        (
            ace_sdk::rate_limits::SLOT_READ,
            slot_request("test-vendor:search", 0),
            400,
        ),
        (
            ace_sdk::rate_limits::SLOT_READ,
            slot_request("Test Vendor", 2),
            400,
        ),
        (
            ace_sdk::rate_limits::PAUSE_READ,
            pause_request("test-vendor:search", 0.0),
            400,
        ),
        (
            ace_sdk::rate_limits::PAUSE_READ,
            pause_request("test-vendor:search", 86_401.0),
            400,
        ),
    ] {
        assert_eq!(
            status(&client.read(task.id, read_name, &request, false).await),
            Some(expected),
            "{read_name} {request}"
        );
    }
    // the refusals take no slot: the pause is what holds them back
    let calls: i32 =
        sqlx::query_scalar("SELECT cardinality(taken) FROM queue.rate_limits WHERE name = $1")
            .bind("test-vendor:search")
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads the row");
    assert_eq!(calls, 0);
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM queue.rate_limits")
        .fetch_all(core.test_db.db().pool())
        .await
        .expect("reads the names");
    assert_eq!(names, ["test-vendor:search"]);

    // archive's task declares no rate limit, so its asks are refused (403) as an undeclared read's
    assert_refusals(
        &core,
        task.id,
        ace_sdk::rate_limits::PAUSE_READ,
        pause_request("test-vendor:search", 30.0),
        pause_request("other-vendor:search", 30.0),
        archive_task.id,
    )
    .await;
}

/// Tasks of several workers, each asking for the limit's last slots at once: the core holds every
/// ask at the limit's row until the test lets them go together, and exactly the slots the limit has
/// left are taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_tasks_take_no_more_slots_than_the_limit_has() {
    let core = vendor_core().await;
    let mut tasks = Vec::new();
    for n in 0..5 {
        root_of(
            &core,
            ace_results::ObservableKind::Fqdn,
            &[&format!("{n}.example.com")],
            SEARCH_MODULE,
        )
        .await;
        let client = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, &format!("w{n}"))
            .expect("a client");
        let task = lease_one(&client, SEARCH_MODULE).await;
        tasks.push((client, task.id));
    }
    // one call in the window, so the limit of 3 has 2 left; the row is held while the asks arrive
    let db = core.test_db.db();
    let mut hold = db.begin().await.expect("begins");
    sqlx::query(
        "INSERT INTO queue.rate_limits (name, taken) VALUES ('test-vendor:search', ARRAY[now()])",
    )
    .execute(hold.conn())
    .await
    .expect("makes the row");
    let asks: Vec<_> = tasks
        .into_iter()
        .map(|(client, task)| {
            tokio::spawn(async move {
                client
                    .read(
                        task,
                        ace_sdk::rate_limits::SLOT_READ,
                        &slot_request("test-vendor:search", 3),
                        false,
                    )
                    .await
            })
        })
        .collect();
    until_sessions_wait(db, 5, "an ask").await;
    hold.commit().await.expect("commits");
    let mut taken = 0;
    for ask in asks {
        // hang guard: five asks of three statements each; a minute only catches a lost lock
        let answer = tokio::time::timeout(Duration::from_secs(60), ask)
            .await
            .expect("an ask ends")
            .expect("the ask didn't panic")
            .expect("answers");
        taken += usize::from(answer["taken"] == true);
    }
    assert_eq!(taken, 2);
}

/// Leases the one task due and runs it as the lookups pool does.
async fn run_next(client: &ace_pool::client::LeaseClient) {
    let modules = Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<vendor::Searches>::lookup(None, &ace_sdk::Secrets::new())
                .expect("the module"),
        ),
    );
    let task = lease_one(client, SEARCH_MODULE).await;
    ace_pool::run::run_in_process(
        client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
}

/// The task's state, and for a delayed one how long until it is due.
async fn state_of(core: &Core, root: uuid::Uuid) -> (String, Option<f64>) {
    sqlx::query_as(
        "SELECT state::text,
                CASE WHEN state = 'delayed' THEN extract(epoch FROM run_after - now())::float8 END
         FROM queue.tasks WHERE root_id = $1 AND module = $2",
    )
    .bind(root)
    .bind(SEARCH_MODULE)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the task")
}

/// The module as a site's vendor module uses the limit: the first task takes the minute's one slot
/// and calls; the next is delayed until the slot frees, holding no pool slot; once it has, a task
/// whose call the vendor refuses with a 429 pauses the limit for its `Retry-After`, which the core
/// logs at INFO with who set it, and every other task is delayed until the pause ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_module_takes_a_slot_delays_without_one_and_pauses_every_process_on_a_429() {
    let core = vendor_core().await;
    let logs = ace_testkit::LogCapture::all_threads();
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let fqdn = ace_results::ObservableKind::Fqdn;

    // the first take is after this, so the slot it takes frees at most a minute after it
    let started = Instant::now();
    let first = root_of(&core, fqdn, &["a.example.com"], SEARCH_MODULE).await;
    run_next(&client).await;
    let (state, _) = state_of(&core, first).await;
    assert_eq!(state, "done", "the first task took the slot and called");

    let second = root_of(&core, fqdn, &["b.example.com"], SEARCH_MODULE).await;
    run_next(&client).await;
    let (state, due_in) = state_of(&core, second).await;
    assert_eq!(state, "delayed");
    assert_remaining(due_in.expect("a run_after"), 60.0, started.elapsed());

    // the minute has passed
    sqlx::query("UPDATE queue.rate_limits SET taken = '{}'")
        .execute(core.test_db.db().pool())
        .await
        .expect("empties the window");
    let started = Instant::now();
    let throttled = root_of(&core, fqdn, &["throttled.example.com"], SEARCH_MODULE).await;
    run_next(&client).await;
    let retry_after = vendor::RETRY_AFTER.as_secs_f64();
    assert_remaining(pause_left(&core).await, retry_after, started.elapsed());
    assert_eq!(state_of(&core, throttled).await.0, "delayed");
    let throttled_task: i64 = sqlx::query_scalar("SELECT id FROM queue.tasks WHERE root_id = $1")
        .bind(throttled)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the task");
    // every thread's records, so only this test's task's
    let task_field = format!("task={throttled_task}");
    let text = logs.text();
    let line = text
        .lines()
        .find(|line| {
            line.contains("rate limit test-vendor:search paused") && line.contains(&task_field)
        })
        .unwrap_or_else(|| panic!("no pause logged: {text}"));
    for field in [
        " INFO ",
        "rate_limit=\"test-vendor:search\"",
        "module=\"test_vendor_search\"",
        "worker=\"test/w1\"",
    ] {
        assert!(line.contains(field), "{field} isn't in {line}");
    }

    // the window is empty, but the pause holds every task back
    sqlx::query("UPDATE queue.rate_limits SET taken = '{}'")
        .execute(core.test_db.db().pool())
        .await
        .expect("empties the window");
    let held = root_of(&core, fqdn, &["d.example.com"], SEARCH_MODULE).await;
    run_next(&client).await;
    let (state, due_in) = state_of(&core, held).await;
    assert_eq!(state, "delayed");
    assert_remaining(due_in.expect("a run_after"), retry_after, started.elapsed());
}

/// A context of the vendor's module for task `task`, whose reads go through `client`.
fn context(client: &ace_pool::client::LeaseClient, task: i64) -> ace_sdk::TaskContext<()> {
    ace_sdk::TaskContext::new::<vendor::Searches>(
        uuid::Uuid::new_v4(),
        ace_sdk::Observable::new(ace_results::ObservableKind::Fqdn, "a.example.com"),
        Arc::new(()),
    )
    .with_task_id(task)
    .with_reader(Some(Arc::new(client.reads())))
}

/// ace3's `fail_open`: with the core unreachable, a take answers as the limit says, a slot or a
/// window's wait, and says so at WARN; a pause the core didn't record is logged, not returned.
#[tokio::test]
async fn without_the_core_a_take_answers_as_the_limit_says_and_is_logged() {
    let core = vendor_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    core.stop_api().await;
    let ctx = context(&client, 4242);
    // the test's runtime has one thread, which the SDK's records are made on
    let logs = ace_testkit::LogCapture::this_thread();

    let closed = ctx.take_slot(&vendor::SEARCH).await.expect("answers");
    assert_eq!(
        closed,
        ace_sdk::rate_limits::Slot::Wait(vendor::SEARCH.window)
    );
    let open = ace_sdk::rate_limits::RateLimit {
        fail_open: true,
        ..vendor::SEARCH
    };
    let opened = ctx.take_slot(&open).await.expect("answers");
    assert_eq!(opened, ace_sdk::rate_limits::Slot::Taken);
    ctx.pause_rate_limit(vendor::SEARCH.name, Duration::from_secs(30))
        .await;

    let text = logs.text();
    let warnings: Vec<&str> = text
        .lines()
        .filter(|line| {
            line.contains(" WARN ")
                && line.contains("test-vendor:search")
                && line.contains("task=4242")
        })
        .collect();
    assert_eq!(warnings.len(), 3, "{text}");
    assert!(warnings[0].contains("fail_open=false") && warnings[0].contains("waits a window"));
    assert!(warnings[1].contains("fail_open=true") && warnings[1].contains("goes ahead"));
    assert!(warnings[2].contains("didn't record the pause"));
    for warning in &warnings {
        // the error with its sources, each a field's element
        assert!(
            warning.contains("error.sources=[") && warning.contains("Connection refused"),
            "{warning}"
        );
    }
    // nothing reached the database
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM queue.rate_limits")
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(rows, 0);
}

/// A database that fails the take answers 503, which the module takes as the core being
/// unreachable; a lost lease is the module's cancellation, and an undeclared limit an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failing_database_answers_503_and_the_module_follows_the_limit() {
    let core = vendor_core().await;
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["a.example.com"],
        SEARCH_MODULE,
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, SEARCH_MODULE).await;
    sqlx::query("ALTER TABLE queue.rate_limits RENAME TO rate_limits_gone")
        .execute(core.test_db.db().pool())
        .await
        .expect("takes the table away");
    assert_eq!(
        status(
            &client
                .read(
                    task.id,
                    ace_sdk::rate_limits::SLOT_READ,
                    &slot_request("test-vendor:search", 1),
                    false,
                )
                .await
        ),
        Some(503)
    );
    let ctx = context(&client, task.id);
    assert_eq!(
        ctx.take_slot(&vendor::SEARCH).await.expect("answers"),
        ace_sdk::rate_limits::Slot::Wait(vendor::SEARCH.window)
    );

    let undeclared = ace_sdk::rate_limits::RateLimit {
        name: "other-vendor:search",
        ..vendor::SEARCH
    };
    assert!(matches!(
        ctx.take_slot(&undeclared).await,
        Err(ace_sdk::ModuleError::Other(_))
    ));
    // another worker's ask is a lost lease
    let other = context(&client.as_worker("w2"), task.id);
    assert!(matches!(
        other.take_slot(&vendor::SEARCH).await,
        Err(ace_sdk::ModuleError::Cancelled)
    ));
}

/// The line of `text` at `level` that holds every one of `parts`, or the test fails with the text.
fn logged<'a>(text: &'a str, level: &str, parts: &[&str]) -> &'a str {
    text.lines()
        .find(|line| line.contains(&format!(" {level} ")) && parts.iter().all(|p| line.contains(p)))
        .unwrap_or_else(|| panic!("no {level} line with {parts:?}: {text}"))
}

/// What the SDK does with a take or a pause the core refuses, or can't make: a take the core refuses
/// (400, a limit of 0) is an error to the module, logged at ERROR; a pause of a limit the module
/// doesn't declare, or one the core refuses (400, a name it doesn't take), is logged at ERROR, and a
/// pause for a task whose lease is lost at WARN, neither returned.
#[tokio::test]
async fn a_take_or_pause_the_core_refuses_is_logged() {
    let core = vendor_core().await;
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["a.example.com"],
        SEARCH_MODULE,
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, SEARCH_MODULE).await;
    let ctx = context(&client, task.id);
    let task_field = format!("task={}", task.id);
    // the test's runtime has one thread, which the SDK's records are made on
    let logs = ace_testkit::LogCapture::this_thread();

    let no_calls = ace_sdk::rate_limits::RateLimit {
        limit: 0,
        ..vendor::SEARCH
    };
    assert!(matches!(
        ctx.take_slot(&no_calls).await,
        Err(ace_sdk::ModuleError::Other(_))
    ));
    logged(
        &logs.text(),
        "ERROR",
        &[
            "rate limit test-vendor:search: the core refused the take",
            &task_field,
            "400",
        ],
    );

    ctx.pause_rate_limit("other-vendor:search", Duration::from_secs(30))
        .await;
    logged(
        &logs.text(),
        "ERROR",
        &["rate limit other-vendor:search: no pause", "isn't declared"],
    );

    ctx.pause_rate_limit(vendor::NOT_A_NAME, Duration::from_secs(30))
        .await;
    logged(
        &logs.text(),
        "ERROR",
        &[
            "rate limit Not A Name: the core refused the pause",
            &task_field,
            "400",
        ],
    );

    let other = context(&client.as_worker("w2"), task.id);
    other
        .pause_rate_limit(vendor::SEARCH.name, Duration::from_secs(30))
        .await;
    logged(
        &logs.text(),
        "WARN",
        &[
            "rate limit test-vendor:search: the core didn't record the pause",
            &task_field,
        ],
    );
    // none of them paused anything
    let paused: i64 =
        sqlx::query_scalar("SELECT count(*) FROM queue.rate_limits WHERE paused_until IS NOT NULL")
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts");
    assert_eq!(paused, 0);
}

/// The error a read fails with, whose cause is beneath it, as a body that doesn't decode is.
#[derive(Debug, thiserror::Error)]
#[error("error decoding response body")]
struct Undecodable(#[source] std::io::Error);

/// A reader whose every read fails with `Undecodable`.
struct UndecodableReads;

impl ace_sdk::reads::Reader for UndecodableReads {
    fn read<'a>(
        &'a self,
        _task: i64,
        read: &'static str,
        _request: serde_json::Value,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<serde_json::Value, ace_sdk::reads::ReadError>>
                + Send
                + 'a,
        >,
    > {
        let error = ace_sdk::reads::ReadError::Other {
            read,
            source: Box::new(Undecodable(std::io::Error::other(
                "expected value at line 1 column 1",
            ))),
        };
        Box::pin(async move { Err(error) })
    }
}

/// A take or pause that fails for a reason with a cause beneath it logs the cause too, so the log
/// alone says why.
#[tokio::test]
async fn a_failed_take_or_pause_logs_its_error_with_every_cause() {
    let ctx = ace_sdk::TaskContext::new::<vendor::Searches>(
        uuid::Uuid::new_v4(),
        ace_sdk::Observable::new(ace_results::ObservableKind::Fqdn, "a.example.com"),
        Arc::new(()),
    )
    .with_task_id(4343)
    .with_reader(Some(Arc::new(UndecodableReads)));
    let logs = ace_testkit::LogCapture::this_thread();

    assert!(matches!(
        ctx.take_slot(&vendor::SEARCH).await,
        Err(ace_sdk::ModuleError::Other(_))
    ));
    ctx.pause_rate_limit(vendor::SEARCH.name, Duration::from_secs(30))
        .await;
    let text = logs.text();
    for message in ["the core refused the take", "the core refused the pause"] {
        logged(
            &text,
            "ERROR",
            &[
                message,
                "task=4343",
                "error decoding response body",
                "expected value at line 1 column 1",
            ],
        );
    }
}

/// A pause of 0, as a vendor's `Retry-After: 0` or a date already past gives, pauses everyone for
/// the shortest pause rather than being refused, and one past `MAX_PAUSE` for that long; each is
/// logged at WARN.
#[tokio::test]
async fn a_pause_out_of_bounds_is_clamped_and_logged() {
    let core = vendor_core().await;
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["a.example.com"],
        SEARCH_MODULE,
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, SEARCH_MODULE).await;
    let ctx = context(&client, task.id);
    let task_field = format!("task={}", task.id);
    let logs = ace_testkit::LogCapture::this_thread();

    ctx.pause_rate_limit(vendor::SEARCH.name, Duration::ZERO)
        .await;
    logged(
        &logs.text(),
        "WARN",
        &[
            "a pause of 0.000 seconds is out of bounds, so it is 0.001",
            &task_field,
        ],
    );
    // recorded, and over by now
    assert!(pause_left(&core).await <= ace_sdk::rate_limits::MIN_PAUSE.as_secs_f64());

    let started = Instant::now();
    ctx.pause_rate_limit(vendor::SEARCH.name, Duration::from_secs(10 * 24 * 3600))
        .await;
    logged(
        &logs.text(),
        "WARN",
        &[
            "a pause of 864000.000 seconds is out of bounds, so it is 86400.000",
            &task_field,
        ],
    );
    let max = ace_sdk::rate_limits::MAX_PAUSE.as_secs_f64();
    assert_remaining(pause_left(&core).await, max, started.elapsed());
}
