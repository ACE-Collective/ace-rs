//! Postgres's notifications (`LISTEN`/`NOTIFY`), on one connection per `Db` outside its pool.
//!
//! sqlx's `PgListener::connect_with(pool)` keeps one of the pool's connections for as long as the
//! listener lives, so each listener took a connection from the transactions for good: five of
//! `ace serve`'s ten, six with an alert page open (#41). Here every listener of a `Db` subscribes to
//! one connection of its own, in a pool of one that no transaction uses. A task reads that
//! connection and hands each notification to the channel's subscribers through a `broadcast`
//! channel. So a process holds at most one listener connection for each `Db` it built (`ace serve`
//! builds one), from its first subscription for as long as the `Db` lives, and a subscription takes
//! no connection. A channel stays listened to once anything has subscribed to it, with or without subscribers:
//! the notifications nobody waits for are dropped here.
//!
//! A notification sent while the connection is down is lost. So when the connection comes back after
//! a loss, every subscriber gets `Notice::Missed` and checks again for what it waits for, as it does
//! when its own fallback timeout passes. A subscriber that falls more than `BUFFER` notices behind
//! gets one too. Every wait here is bounded (`Timing::DEFAULT`): connecting, each `LISTEN`, and a
//! round trip on a connection that has heard nothing for `quiet`, which finds a connection that died
//! without a word. Reconnecting backs off from 1 s to 30 s, and each failed attempt is logged at
//! ERROR with what a direct connection says went wrong: until one succeeds, every waiter falls back
//! to its poll.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgListener, PgNotification, PgPoolOptions};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::db::DbError;

/// How many notices a subscriber may fall behind before it gets `Notice::Missed` in their place.
const BUFFER: usize = 1024;

/// The listener's bounds. Only the tests change them, to reach each in a moment.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// The longest the pool of one may take to open a connection, and a direct connection the same
    /// again to say why it couldn't.
    connect: Duration,
    /// The longest one `LISTEN`, or the round trip on a quiet connection, may take. A new
    /// connection's `LISTEN`s get it on top of `connect`.
    statement: Duration,
    /// The longest `subscribe` waits for the listener's task: a connection attempt and a `LISTEN`.
    subscribe: Duration,
    /// How long the connection may hear nothing before a round trip checks it is still there.
    quiet: Duration,
    first_backoff: Duration,
    max_backoff: Duration,
}

impl Timing {
    const DEFAULT: Timing = Timing {
        connect: Duration::from_secs(10),
        statement: Duration::from_secs(5),
        subscribe: Duration::from_secs(20),
        quiet: Duration::from_secs(30),
        first_backoff: Duration::from_secs(1),
        max_backoff: Duration::from_secs(30),
    };

    /// The wait before the attempt after the `failures`th: doubling from `first_backoff`, up to
    /// `max_backoff`.
    fn backoff(&self, failures: u32) -> Duration {
        self.first_backoff
            .saturating_mul(1 << failures.saturating_sub(1).min(16))
            .min(self.max_backoff)
    }
}

/// What a subscriber hears.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// A notification on the channel, with its payload.
    Payload(String),
    /// Notifications may have been lost: the connection was down, or the subscriber fell behind.
    /// Check again for whatever a notification would have said.
    Missed,
}

/// A `Db`'s listener: one connection outside the pool, shared by every subscription. Cheap to clone.
#[derive(Clone)]
pub struct Notifications {
    hub: Arc<Hub>,
}

struct Hub {
    options: PgConnectOptions,
    timing: Timing,
    channels: Arc<Channels>,
    task: Mutex<Option<Running>>,
}

struct Running {
    commands: mpsc::UnboundedSender<Listen>,
    handle: JoinHandle<()>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        if let Some(running) = lock(&self.task).take() {
            running.handle.abort();
        }
    }
}

/// Each channel's sender, which a subscription's receiver comes from.
#[derive(Default)]
struct Channels {
    senders: Mutex<HashMap<String, broadcast::Sender<Notice>>>,
}

impl Channels {
    fn subscribe(&self, channel: &str) -> broadcast::Receiver<Notice> {
        lock(&self.senders)
            .entry(channel.to_owned())
            .or_insert_with(|| broadcast::channel(BUFFER).0)
            .subscribe()
    }

    fn send(&self, channel: &str, notice: Notice) {
        if let Some(sender) = lock(&self.senders).get(channel) {
            // no receiver is fine: nobody is waiting on the channel now
            if sender.send(notice).is_err() {
                tracing::trace!(channel, "a notification with nobody waiting");
            }
        }
    }

    fn missed(&self) {
        for (channel, sender) in lock(&self.senders).iter() {
            if sender.send(Notice::Missed).is_err() {
                tracing::trace!(channel, "a missed notice with nobody waiting");
            }
        }
    }

    fn names(&self) -> Vec<String> {
        lock(&self.senders).keys().cloned().collect()
    }

    fn subscribers(&self, channel: &str) -> usize {
        lock(&self.senders)
            .get(channel)
            .map_or(0, broadcast::Sender::receiver_count)
    }
}

/// A subscription's request that the connection listen on its channel, answered once it does, or
/// once the connection is down and a `Notice::Missed` will follow when it is back.
struct Listen {
    channel: String,
    done: oneshot::Sender<()>,
}

/// One subscriber's notices on one channel. It holds no connection.
pub struct Subscription {
    receiver: broadcast::Receiver<Notice>,
    // keeps the channel's sender, so `recv` never finds it closed
    channels: Arc<Channels>,
}

impl Subscription {
    /// The next notice. Cancel-safe, as `broadcast::Receiver::recv` is.
    pub async fn recv(&mut self) -> Notice {
        match self.receiver.recv().await {
            Ok(notice) => notice,
            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                tracing::debug!(skipped, "a subscriber fell behind its notifications");
                Notice::Missed
            }
            // the sender is in `channels`, which this holds, so it isn't closed while this lives
            Err(broadcast::error::RecvError::Closed) => Notice::Missed,
        }
    }

    /// Another subscription to the same channel, from now on, without asking the listener again.
    pub fn resubscribe(&self) -> Subscription {
        Subscription {
            receiver: self.receiver.resubscribe(),
            channels: self.channels.clone(),
        }
    }
}

impl std::fmt::Debug for Subscription {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Subscription").finish_non_exhaustive()
    }
}

impl Notifications {
    /// A listener that connects with `options` when the first subscription asks it to.
    pub(crate) fn new(options: PgConnectOptions) -> Notifications {
        Notifications::with_timing(options, Timing::DEFAULT)
    }

    fn with_timing(options: PgConnectOptions, timing: Timing) -> Notifications {
        Notifications {
            hub: Arc::new(Hub {
                options,
                timing,
                channels: Arc::default(),
                task: Mutex::new(None),
            }),
        }
    }

    /// Subscribes to `channel`. When this returns, the connection listens on it, or is down and the
    /// subscription will get `Notice::Missed` when it is back, so a caller that checks the state it
    /// waits on after this misses nothing. It fails only when the listener's task doesn't answer
    /// within its bound (20 s), as when a connection attempt to a server that never answers holds it.
    pub async fn subscribe(&self, channel: &str) -> Result<Subscription, DbError> {
        let subscription = Subscription {
            receiver: self.hub.channels.subscribe(channel),
            channels: self.hub.channels.clone(),
        };
        let (done, answered) = oneshot::channel();
        let request = Listen {
            channel: channel.to_owned(),
            done,
        };
        if self.hub.commands().send(request).is_err() {
            return Err(DbError::Listener(
                "the listener's task has ended".to_owned(),
            ));
        }
        let bound = self.hub.timing.subscribe;
        match tokio::time::timeout(bound, answered).await {
            Ok(Ok(())) => Ok(subscription),
            Ok(Err(_)) => Err(DbError::Listener(
                "the listener's task has ended".to_owned(),
            )),
            Err(_) => Err(DbError::Listener(format!(
                "the listener didn't take the subscription to {channel} within {bound:?}"
            ))),
        }
    }

    /// How many subscriptions `channel` has, for a test to wait until its listeners are set up.
    pub fn subscribers(&self, channel: &str) -> usize {
        self.hub.channels.subscribers(channel)
    }
}

impl std::fmt::Debug for Notifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifications").finish_non_exhaustive()
    }
}

impl Hub {
    /// The running task's requests, starting the task if it isn't running.
    fn commands(&self) -> mpsc::UnboundedSender<Listen> {
        let mut task = lock(&self.task);
        if let Some(running) = task.as_ref()
            && !running.handle.is_finished()
        {
            return running.commands.clone();
        }
        // a task that ended early (it has no way to but a panic) leaves subscribers that the new
        // one listens for at once, and tells they may have missed something
        let restarted = task.is_some();
        let listening = if restarted {
            self.channels.names()
        } else {
            Vec::new()
        };
        let (commands, requests) = mpsc::unbounded_channel();
        let handle = tokio::spawn(listen(
            self.options.clone(),
            self.timing,
            self.channels.clone(),
            requests,
            listening,
            restarted,
        ));
        *task = Some(Running {
            commands: commands.clone(),
            handle,
        });
        commands
    }
}

/// What the listener's task waited for.
enum Event {
    Request(Option<Listen>),
    Heard(Result<Result<Option<PgNotification>, sqlx::Error>, tokio::time::error::Elapsed>),
    Retry,
}

/// The listener's task: keeps one connection listening on every channel subscribed to, hands each
/// notification to the channel's subscribers, and reconnects when the connection is lost. It ends
/// when the `Hub` drops, which aborts it.
async fn listen(
    options: PgConnectOptions,
    timing: Timing,
    channels: Arc<Channels>,
    mut requests: mpsc::UnboundedReceiver<Listen>,
    mut listening: Vec<String>,
    // a notification may have been lost since the last connection, so subscribers are told so
    // when the next one opens
    mut missed: bool,
) {
    let mut listener: Option<PgListener> = None;
    let mut failures: u32 = 0;
    let mut retry_at = Instant::now();
    // when the connection is checked if it hears nothing first; kept across the loop's passes, so
    // requests that end a pass, such as repeated subscriptions, don't put the check off
    let mut heard_by = Instant::now() + timing.quiet;
    loop {
        if listener.is_none() && Instant::now() >= retry_at {
            match connect(&options, &listening, &timing).await {
                Ok(connected) => {
                    listener = Some(connected);
                    heard_by = Instant::now() + timing.quiet;
                    if failures > 0 || missed {
                        tracing::info!(
                            channels = ?listening,
                            attempts = failures + 1,
                            "the notification listener reconnected"
                        );
                    }
                    failures = 0;
                    if missed {
                        channels.missed();
                        missed = false;
                    }
                }
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let backoff = timing.backoff(failures);
                    tracing::error!(
                        channels = ?listening,
                        host = options.get_host(),
                        port = options.get_port(),
                        attempt = failures,
                        retry_in_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                        "the notification listener can't connect, so waiters fall back to their polls: {e}"
                    );
                    retry_at = Instant::now() + backoff;
                }
            }
        }
        let event = match listener.as_mut() {
            Some(connected) => tokio::select! {
                request = requests.recv() => Event::Request(request),
                heard = tokio::time::timeout_at(heard_by, connected.try_recv()) => Event::Heard(heard),
            },
            None => tokio::select! {
                request = requests.recv() => Event::Request(request),
                () = tokio::time::sleep_until(retry_at) => Event::Retry,
            },
        };
        let lost = match event {
            // every `Notifications` is gone, and the hub's drop aborts this anyway
            Event::Request(None) => return,
            Event::Request(Some(request)) => {
                let mut lost = None;
                if !listening.contains(&request.channel) {
                    if let Some(connected) = listener.as_mut() {
                        match tokio::time::timeout(
                            timing.statement,
                            connected.listen(&request.channel),
                        )
                        .await
                        {
                            Ok(Ok(())) => heard_by = Instant::now() + timing.quiet,
                            Ok(Err(e)) => lost = Some(format!("LISTEN failed: {e}")),
                            Err(_) => {
                                lost = Some(format!(
                                    "LISTEN didn't answer within {:?}",
                                    timing.statement
                                ));
                            }
                        }
                    } else {
                        // the next connection listens on it, and says what it may have missed
                        missed = true;
                    }
                    // a reconnect listens on it, whether or not this LISTEN worked
                    listening.push(request.channel);
                }
                if request.done.send(()).is_err() {
                    tracing::debug!("a subscriber stopped waiting before its LISTEN");
                }
                lost
            }
            Event::Heard(Ok(Ok(Some(notification)))) => {
                heard_by = Instant::now() + timing.quiet;
                channels.send(
                    notification.channel(),
                    Notice::Payload(notification.payload().to_owned()),
                );
                None
            }
            Event::Heard(Ok(Ok(None))) => Some("the connection closed".to_owned()),
            Event::Heard(Ok(Err(e))) => Some(e.to_string()),
            Event::Heard(Err(_)) => match listener.as_mut() {
                Some(connected) => match ping(connected, &listening, &timing).await {
                    Ok(()) => {
                        heard_by = Instant::now() + timing.quiet;
                        None
                    }
                    Err(why) => Some(why),
                },
                None => None,
            },
            Event::Retry => None,
        };
        if let Some(why) = lost {
            tracing::warn!(
                channels = ?listening,
                "the notification listener lost its connection, so it reconnects: {why}"
            );
            listener = None;
            missed = true;
            retry_at = Instant::now();
        }
    }
}

/// A new connection, in a pool of its own, listening on `channels`.
async fn connect(
    options: &PgConnectOptions,
    channels: &[String],
    timing: &Timing,
) -> Result<PgListener, String> {
    // a pool of one per connection: a lost connection's pool goes with it, so a new one never
    // waits for the old connection to be given back
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(timing.connect)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect_lazy_with(options.clone());
    let opening = async {
        let mut listener = PgListener::connect_with(&pool).await?;
        // a lost connection comes back through `connect`, which backs off and logs, not sqlx's
        listener.eager_reconnect(false);
        if !channels.is_empty() {
            listener
                .listen_all(channels.iter().map(String::as_str))
                .await?;
        }
        Ok::<_, sqlx::Error>(listener)
    };
    let bound = timing.connect + timing.statement;
    match tokio::time::timeout(bound, opening).await {
        Ok(Ok(listener)) => Ok(listener),
        // the pool tries again quietly on a refused connection, a full server or one starting up,
        // until its deadline, and then says only that it timed out: a direct attempt says which
        Ok(Err(sqlx::Error::PoolTimedOut)) => Err(format!(
            "no connection within {:?}; a direct connection: {}",
            timing.connect,
            why_not(options, timing).await
        )),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("it didn't connect and listen within {bound:?}")),
    }
}

/// Why a connection can't be opened, from one direct attempt, bounded by `timing.connect`.
async fn why_not(options: &PgConnectOptions, timing: &Timing) -> String {
    use sqlx::Connection as _;
    match tokio::time::timeout(timing.connect, sqlx::PgConnection::connect_with(options)).await {
        Ok(Ok(connection)) => {
            // it was a passing failure; closing it is a courtesy the server doesn't need
            if let Ok(Err(e)) = tokio::time::timeout(timing.statement, connection.close()).await {
                tracing::debug!("closing the direct connection failed: {e}");
            }
            "it connected, so the failure has passed".to_owned()
        }
        Ok(Err(e)) => e.to_string(),
        Err(_) => format!("it didn't answer within {:?}", timing.connect),
    }
}

/// A round trip on a quiet connection. It is a `LISTEN` on a channel already listened to, which
/// changes nothing, so the connection still reads as a listener in `pg_stat_activity`
/// (`tools/task-cost/measure` tells the core's connections by that).
async fn ping(
    listener: &mut PgListener,
    channels: &[String],
    timing: &Timing,
) -> Result<(), String> {
    let statement = match channels.first() {
        Some(channel) => format!(r#"LISTEN "{}""#, channel.replace('"', "\"\"")),
        None => "SELECT 1".to_owned(),
    };
    match tokio::time::timeout(
        timing.statement,
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement)).execute(&mut *listener),
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("the check of a quiet connection failed: {e}")),
        Err(_) => Err(format!(
            "the check of a quiet connection didn't answer within {:?}",
            timing.statement
        )),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // nothing panics while holding these, and what they hold is whole if something did
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_up_to_its_cap() {
        let timing = Timing::DEFAULT;
        let waits: Vec<u64> = (1..=7).map(|n| timing.backoff(n).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(timing.backoff(u32::MAX), timing.max_backoff);
    }

    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use sqlx::postgres::PgSslMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::testing::TestDb;

    /// Bounds short enough to reach each in a moment.
    fn short(connect_ms: u64, statement_ms: u64, subscribe_ms: u64, quiet_ms: u64) -> Timing {
        Timing {
            connect: Duration::from_millis(connect_ms),
            statement: Duration::from_millis(statement_ms),
            subscribe: Duration::from_millis(subscribe_ms),
            quiet: Duration::from_millis(quiet_ms),
            first_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(100),
        }
    }

    /// Waits until the captured log holds `wanted`.
    async fn logged(logs: &ace_testkit::LogCapture, wanted: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let text = logs.text();
            if text.contains(wanted) {
                return text;
            }
            // hang guard: the bounds under test are under 2 s; this only stops a listener that never
            // logs from hanging the run
            assert!(
                Instant::now() < deadline,
                "never logged {wanted:?}:\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The next notice, under a hang guard.
    async fn next(subscription: &mut Subscription) -> Notice {
        // hang guard: the bounds under test are under 2 s; this only stops a notice that never comes
        // from hanging the run
        tokio::time::timeout(Duration::from_secs(60), subscription.recv())
            .await
            .expect("a notice")
    }

    /// A proxy in front of the test's Postgres that can stop passing bytes on a connection while
    /// keeping it open, as a connection that died without a word looks from either end.
    struct Proxy {
        port: u16,
        state: Arc<ProxyState>,
        task: JoinHandle<()>,
    }

    #[derive(Default)]
    struct ProxyState {
        next: AtomicU64,
        /// Connections numbered below this pass nothing more.
        stalled_below: AtomicU64,
        /// A connection passes nothing more from its client's first `LISTEN` on.
        stall_at_listen: AtomicBool,
        /// A new connection is closed at once, as a server that refuses it.
        refuse: AtomicBool,
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Proxy {
        async fn start(upstream: (String, u16)) -> Proxy {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("binds");
            let port = listener.local_addr().expect("an address").port();
            let state = Arc::new(ProxyState::default());
            let shared = state.clone();
            let task = tokio::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                while let Ok((client, _)) = listener.accept().await {
                    let id = shared.next.fetch_add(1, Ordering::SeqCst);
                    if shared.refuse.load(Ordering::SeqCst) {
                        drop(client);
                        continue;
                    }
                    let Ok(server) = tokio::net::TcpStream::connect(upstream.clone()).await else {
                        continue;
                    };
                    let stalled = Arc::new(AtomicBool::new(false));
                    let (client_read, client_write) = client.into_split();
                    let (server_read, server_write) = server.into_split();
                    connections.spawn(pump(
                        client_read,
                        server_write,
                        id,
                        shared.clone(),
                        stalled.clone(),
                        true,
                    ));
                    connections.spawn(pump(
                        server_read,
                        client_write,
                        id,
                        shared.clone(),
                        stalled,
                        false,
                    ));
                }
            });
            Proxy { port, state, task }
        }

        /// The connections open now pass nothing more; new ones pass everything.
        fn stall_open(&self) {
            let next = self.state.next.load(Ordering::SeqCst);
            self.state.stalled_below.store(next, Ordering::SeqCst);
        }

        fn refuse(&self, on: bool) {
            self.state.refuse.store(on, Ordering::SeqCst);
        }

        fn stall_at_listen(&self, on: bool) {
            self.state.stall_at_listen.store(on, Ordering::SeqCst);
        }

        /// The test's database through the proxy.
        fn options(&self, test_db: &TestDb) -> PgConnectOptions {
            test_db
                .config()
                .connect_options()
                .host("127.0.0.1")
                .port(self.port)
                .ssl_mode(PgSslMode::Disable)
        }
    }

    /// Passes bytes one way until the connection stalls, then reads and drops them, so neither end
    /// sees the connection close.
    async fn pump(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        id: u64,
        state: Arc<ProxyState>,
        stalled: Arc<AtomicBool>,
        from_client: bool,
    ) {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            let read = match from.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            let bytes = &buffer[..read];
            if from_client
                && state.stall_at_listen.load(Ordering::SeqCst)
                && bytes.windows(6).any(|w| w == b"LISTEN")
            {
                stalled.store(true, Ordering::SeqCst);
            }
            if stalled.load(Ordering::SeqCst) || id < state.stalled_below.load(Ordering::SeqCst) {
                continue;
            }
            if to.write_all(bytes).await.is_err() {
                return;
            }
        }
    }

    fn upstream(test_db: &TestDb) -> (String, u16) {
        let options = test_db.config().connect_options();
        (options.get_host().to_owned(), options.get_port())
    }

    /// With Postgres refusing connections, each attempt to connect is an ERROR that says it was
    /// refused, with the host and port, not that a pool timed out; and a subscription is still taken,
    /// to hear `Notice::Missed` once the connection opens. The runtime has one thread, so the
    /// listener's task logs on the thread the capture follows.
    #[tokio::test]
    async fn a_listener_that_cant_connect_logs_why_at_error_and_still_subscribes() {
        let logs = ace_testkit::LogCapture::this_thread();
        // nothing listens on port 1
        let notifications = Notifications::with_timing(
            PgConnectOptions::new()
                .host("127.0.0.1")
                .port(1)
                .username("nobody"),
            short(300, 300, 5_000, 30_000),
        );
        let subscription = notifications.subscribe("ace_rs_test").await;
        assert!(subscription.is_ok(), "{subscription:?}");
        assert_eq!(notifications.subscribers("ace_rs_test"), 1);
        // the task answers a subscription only after its first attempt to connect
        let text = logs.text();
        let line = text
            .lines()
            .find(|line| line.contains("the notification listener can't connect"))
            .unwrap_or_else(|| panic!("no ERROR:\n{text}"));
        assert!(line.contains("ERROR"), "{line}");
        assert!(line.contains("a direct connection:"), "{line}");
        assert!(line.to_lowercase().contains("refused"), "{line}");
        assert!(line.contains("port=1"), "{line}");
    }

    /// A server that accepts and never answers: the pool of one gives up at its bound, a direct
    /// attempt says the server didn't answer, and a subscription made while that attempt runs fails at
    /// its own bound. One made after the attempt is taken.
    #[tokio::test]
    async fn a_server_that_never_answers_bounds_the_connect_and_the_subscription() {
        let logs = ace_testkit::LogCapture::this_thread();
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binds");
        let port = silent.local_addr().expect("an address").port();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = silent.accept().await {
                held.push(socket);
            }
        });
        // an attempt is the pool's 300 ms and the direct one's 300 ms, longer than a subscription waits
        let notifications = Notifications::with_timing(
            PgConnectOptions::new()
                .host("127.0.0.1")
                .port(port)
                .username("nobody"),
            short(300, 300, 400, 30_000),
        );
        let first = notifications.subscribe("ace_rs_test").await;
        let error = first
            .expect_err("the subscription outlasts its bound")
            .to_string();
        assert!(error.contains("didn't take the subscription"), "{error}");
        let second = notifications.subscribe("ace_rs_test").await;
        assert!(second.is_ok(), "{second:?}");
        let text = logged(&logs, "the notification listener can't connect").await;
        let line = text
            .lines()
            .find(|line| line.contains("the notification listener can't connect"))
            .unwrap_or_default();
        assert!(line.contains("ERROR"), "{line}");
        assert!(
            line.contains(
                "no connection within 300ms; a direct connection: it didn't answer within 300ms"
            ),
            "{line}"
        );
        assert!(line.contains(&format!("port={port}")), "{line}");
        holder.abort();
    }

    /// A `LISTEN` that never answers: the subscription's is cut at its bound and the connection is
    /// taken for lost (WARN); the new connection's `LISTEN`s never answer either, so that attempt is
    /// cut at the connect bound (ERROR); once the server answers again the listener connects, its
    /// subscriber hears `Missed`, then notifications.
    #[tokio::test]
    async fn a_listen_that_never_answers_is_bounded_and_the_listener_comes_back() {
        let logs = ace_testkit::LogCapture::this_thread();
        let test_db = TestDb::new().await;
        let proxy = Proxy::start(upstream(&test_db)).await;
        proxy.stall_at_listen(true);
        let notifications =
            Notifications::with_timing(proxy.options(&test_db), short(2_000, 300, 10_000, 30_000));
        let mut subscription = notifications
            .subscribe("ace_rs_test_a")
            .await
            .expect("taken, though its LISTEN didn't answer");
        let text = logged(&logs, "it didn't connect and listen within").await;
        assert!(
            text.lines().any(|line| line.contains("WARN")
                && line.contains("lost its connection")
                && line.contains("LISTEN didn't answer within 300ms")),
            "{text}"
        );
        assert!(
            text.lines().any(|line| line.contains("ERROR")
                && line.contains("it didn't connect and listen within 2.3s")),
            "{text}"
        );
        proxy.stall_at_listen(false);
        assert_eq!(next(&mut subscription).await, Notice::Missed);
        sqlx::query("SELECT pg_notify('ace_rs_test_a', 'after')")
            .execute(test_db.db().pool())
            .await
            .expect("notifies");
        assert_eq!(
            next(&mut subscription).await,
            Notice::Payload("after".to_owned())
        );
    }

    /// The connection stops answering without closing, as a half-open TCP connection does. After
    /// `quiet` with nothing heard, the check's round trip goes unanswered, the listener says it lost
    /// the connection (WARN) and reconnects, and its subscriber hears `Missed`, then notifications.
    /// Subscriptions keep coming meanwhile, every 50 ms, and don't put the check off.
    #[tokio::test]
    async fn a_connection_that_goes_silent_is_found_by_the_quiet_check_however_often_others_subscribe()
     {
        let logs = ace_testkit::LogCapture::this_thread();
        let test_db = TestDb::new().await;
        let proxy = Proxy::start(upstream(&test_db)).await;
        let notifications =
            Notifications::with_timing(proxy.options(&test_db), short(2_000, 300, 10_000, 1_000));
        let mut subscription = notifications
            .subscribe("ace_rs_test_a")
            .await
            .expect("subscribes");
        proxy.stall_open();
        let again = notifications.clone();
        let subscribing = tokio::spawn(async move {
            loop {
                if let Err(e) = again.subscribe("ace_rs_test_a").await {
                    eprintln!("a repeated subscription failed: {e}");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
        assert_eq!(next(&mut subscription).await, Notice::Missed);
        subscribing.abort();
        let text = logs.text();
        assert!(
            text.lines().any(|line| line.contains("WARN")
                && line.contains("lost its connection")
                && line.contains("the check of a quiet connection didn't answer within 300ms")),
            "{text}"
        );
        sqlx::query("SELECT pg_notify('ace_rs_test_a', 'after')")
            .execute(test_db.db().pool())
            .await
            .expect("notifies");
        assert_eq!(
            next(&mut subscription).await,
            Notice::Payload("after".to_owned())
        );
    }

    /// A subscription taken while the listener has no connection yet, its first attempt having
    /// failed, hears `Missed` once the connection opens: what was sent before then was never heard.
    #[tokio::test]
    async fn a_subscription_taken_while_down_hears_missed_once_the_connection_opens() {
        let test_db = TestDb::new().await;
        let proxy = Proxy::start(upstream(&test_db)).await;
        proxy.refuse(true);
        let notifications =
            Notifications::with_timing(proxy.options(&test_db), short(300, 300, 10_000, 30_000));
        let mut subscription = notifications
            .subscribe("ace_rs_test_a")
            .await
            .expect("taken while the listener has no connection");
        proxy.refuse(false);
        assert_eq!(next(&mut subscription).await, Notice::Missed);
        sqlx::query("SELECT pg_notify('ace_rs_test_a', 'after')")
            .execute(test_db.db().pool())
            .await
            .expect("notifies");
        assert_eq!(
            next(&mut subscription).await,
            Notice::Payload("after".to_owned())
        );
    }

    /// A subscriber more than `BUFFER` notifications behind hears `Missed` in their place.
    #[tokio::test]
    async fn a_subscriber_that_falls_behind_hears_missed() {
        let test_db = TestDb::new().await;
        let notifications = test_db.db().notifications();
        let mut behind = notifications
            .subscribe("ace_rs_test_a")
            .await
            .expect("subscribes");
        let mut marker = notifications
            .subscribe("ace_rs_test_b")
            .await
            .expect("subscribes");
        sqlx::raw_sql(
            "SELECT pg_notify('ace_rs_test_a', g::text) FROM generate_series(1, 1100) g;
             SELECT pg_notify('ace_rs_test_b', 'done')",
        )
        .execute(test_db.db().pool())
        .await
        .expect("notifies");
        // the marker was sent last, so every notification on `a` has been handed on by now
        assert_eq!(next(&mut marker).await, Notice::Payload("done".to_owned()));
        assert_eq!(next(&mut behind).await, Notice::Missed);
    }
}
