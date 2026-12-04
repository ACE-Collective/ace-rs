//! PLAN.md 2.21's Done check: shutdown with a hung upstream finishes within its deadline, and
//! the hung task's lease is released. Twice: with a lookup that awaits its upstream, which the
//! task's cancellation stops, and with one stuck in a blocking call, which nothing stops, so
//! the pool abandons it at the deadline and gives its lease back. And when the core doesn't answer
//! that release, shutdown gives it up after `RELEASE_TIMEOUT` and ends all the same.
//!
//! Each bound a test doesn't mean to reach is far past anything the core takes to answer, so a slow
//! core makes a test slower, not wrong (issue #47).

use crate::common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use ace_pool::client::{CALL_TIMEOUT, LeaseClient};
use ace_pool::pool::{AsyncPool, PoolDefinition, PoolStats, RELEASE_TIMEOUT};
use ace_pool::testing;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use common::{Core, TOKEN, root_with_tasks};

/// A bound no test here means to reach: past it, shutdown hangs.
const HANG: Duration = Duration::from_secs(120);

/// An upstream that accepts connections and never answers, until it is dropped, and the number of
/// connections it has accepted.
async fn hung_upstream() -> (
    String,
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Receiver<usize>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let address = listener.local_addr().expect("an address").to_string();
    let (accepted, connections) = tokio::sync::watch::channel(0);
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
            accepted.send_replace(held.len());
        }
    });
    (address, server, connections)
}

/// A pool with one `test_hung` task running, waiting on an upstream that never answers.
struct HungPool {
    core: Core,
    root: Uuid,
    upstream: tokio::task::JoinHandle<()>,
    stop: CancellationToken,
    running: tokio::task::JoinHandle<PoolStats>,
}

impl HungPool {
    async fn start(blocking: bool, grace: Duration, release_timeout: Duration) -> HungPool {
        let core = Core::start(
            testing::test_manifests(),
            &["test_hung"],
            Duration::from_secs(30),
        )
        .await;
        let (address, upstream, mut connections) = hung_upstream().await;
        let root = root_with_tasks(&core, &["slow.example.com".to_owned()], "test_hung").await;
        let modules =
            testing::modules(&json!({"test_hung": {"address": address, "blocking": blocking}}))
                .expect("the test modules");
        let definition = PoolDefinition {
            name: "test".to_owned(),
            modules: Arc::new(modules).into(),
            concurrency: 4,
            sandbox: Default::default(),
        };
        let pool = AsyncPool::new(
            LeaseClient::new(&core.url, TOKEN, "pool").expect("a client"),
            &definition,
        )
        .lease_wait(Duration::from_secs(1))
        .shutdown_grace(grace)
        .release_timeout(release_timeout);
        let stop = CancellationToken::new();
        let running = tokio::spawn({
            let stop = stop.clone();
            async move { pool.run(stop).await }
        });

        // the task is running and waiting on its upstream, which it has connected to
        tokio::time::timeout(
            Duration::from_secs(30),
            connections.wait_for(|accepted| *accepted > 0),
        )
        .await
        .expect("the module connects to its upstream")
        .expect("the upstream is listening");
        HungPool {
            core,
            root,
            upstream,
            stop,
            running,
        }
    }

    /// Stops the pool, and returns how long its shutdown took and how its run went.
    async fn shut_down(&mut self) -> (Duration, PoolStats) {
        let stopping = Instant::now();
        self.stop.cancel();
        // hang guard: past any grace and release timeout a test here gives the pool
        let stats = tokio::time::timeout(HANG * 3, &mut self.running)
            .await
            .expect("shutdown ends")
            .expect("the pool's task");
        let took = stopping.elapsed();
        println!("shut down in {took:?}, {stats:?}");
        (took, stats)
    }

    /// The task's state, owner and attempts.
    async fn task(&self) -> (String, Option<String>, i32) {
        sqlx::query_as(
            "SELECT state::text, lease_owner, attempts FROM queue.tasks WHERE root_id = $1",
        )
        .bind(self.root)
        .fetch_one(self.core.test_db.db().pool())
        .await
        .expect("the task")
    }
}

impl Drop for HungPool {
    fn drop(&mut self) {
        // let a blocked thread go, so the test's runtime can stop
        self.upstream.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_with_an_upstream_that_never_answers_releases_the_lease_in_time() {
    // the cancel stops the lookup, so the task gives its lease back itself; the grace is there only
    // so that a slow answer to that release isn't taken for a task that didn't stop
    let mut pool = HungPool::start(false, HANG, RELEASE_TIMEOUT).await;
    let (_, stats) = pool.shut_down().await;
    assert_eq!(stats.released_at_deadline, 0);
    assert_eq!(pool.task().await, ("queued".to_owned(), None, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_with_a_module_stuck_in_a_blocking_call_releases_the_lease_in_time() {
    // nothing stops the module, so the pool abandons it at the grace's end and gives its lease
    // back; the release may take as long as the core takes to answer it
    let grace = Duration::from_secs(2);
    let mut pool = HungPool::start(true, grace, HANG).await;
    let (took, stats) = pool.shut_down().await;
    assert!(
        took >= grace,
        "{took:?}: abandoned before the grace ran out"
    );
    assert_eq!(stats.released_at_deadline, 1);
    assert_eq!(pool.task().await, ("queued".to_owned(), None, 0));
}

/// The core holds the task's row, so the release at the deadline gets no answer: the pool gives it
/// up after `RELEASE_TIMEOUT` and ends anyway, and the lease runs out at the core in its own time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_gives_up_a_release_the_core_doesnt_answer() {
    let grace = Duration::from_secs(2);
    let mut pool = HungPool::start(true, grace, RELEASE_TIMEOUT).await;
    let mut held = pool.core.test_db.db().pool().begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM queue.tasks WHERE root_id = $1 FOR UPDATE")
        .bind(pool.root)
        .execute(&mut *held)
        .await
        .expect("locks the task's row");

    let (took, stats) = pool.shut_down().await;
    assert_eq!(stats.released_at_deadline, 1);
    assert!(
        took >= grace + RELEASE_TIMEOUT,
        "{took:?}: the release wasn't waited for"
    );
    // hang guard: the client's own timeout would end the release at CALL_TIMEOUT (30 s);
    // RELEASE_TIMEOUT (5 s) ends it well before
    assert!(took < grace + CALL_TIMEOUT, "{took:?}");
    assert_eq!(
        pool.task().await,
        ("running".to_owned(), Some("test/pool".to_owned()), 1)
    );
    held.rollback().await.expect("rolls back");
}
