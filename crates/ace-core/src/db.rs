//! The database: the connection pool, migrations and transactions.
//!
//! Every component builds its pool with `Db::connect`, so there is one way to reach Postgres
//! and one place that sets its limits (ace3 #1023). A write goes through a `Tx`, sqlx's
//! transaction as a value: `commit` consumes it, and dropping it without a commit rolls back,
//! so a failed transaction can't leave a connection stuck for the next caller (ace3 #852).
//! Reads that need no transaction go to `Db::pool`. A transaction holds one connection for
//! its whole unit of work, and nothing inside it takes a second (ace3 #1040).
//!
//! `Db::transaction` runs a closure in a transaction and commits it. When Postgres aborts the
//! transaction with a serialization failure or a deadlock, it rolls the whole transaction back
//! and runs the closure again from the start, so a retry never reruns part of one (ace3 #1084).
//! What must happen only if the transaction commits, such as a log record of what it did, is handed
//! to `Tx::after_commit`: it runs after the commit and never for an attempt that was rolled back.
//!
//! Queries are checked against the migrated schema when they compile. With no database set,
//! the checks read the offline data committed in the workspace's `.sqlx/`; `cargo sqlx prepare
//! --workspace` rewrites it from the dev database after a query or a migration changes.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool, Postgres, SqlSafeStr};
use tracing::Instrument;
use uuid::Uuid;

use crate::notify::Notifications;

/// The migrations in `crates/ace-core/migrations`, built into the binary.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// The version of the newest migration built into the binary: what a migrated database is at.
pub fn latest_migration() -> i64 {
    MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or_default()
}

/// The core's areas, one Postgres schema each.
pub const AREAS: &[&str] = &[
    "analysis",
    "lists",
    "queue",
    "scheduler",
    "service",
    "store",
    "yara",
];

/// The variable that holds the database URL, such as
/// `postgres://ace_rs:password@postgres:5432/ace_rs`.
pub const URL_VAR: &str = "ACE_RS_DATABASE_URL";

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("{URL_VAR} isn't set")]
    NoUrl,
    #[error("invalid database URL in {URL_VAR}: {0}")]
    InvalidUrl(#[source] sqlx::Error),
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    #[error(transparent)]
    Migrate(#[from] MigrateError),
    /// A row the code can't read, such as an observable type it doesn't know.
    #[error("unreadable row: {0}")]
    Decode(String),
    /// The notification listener couldn't take a subscription (`crate::notify`).
    #[error("the notification listener: {0}")]
    Listener(String),
}

/// SQLSTATE `serialization_failure`.
pub const SERIALIZATION_FAILURE: &str = "40001";
/// SQLSTATE `deadlock_detected`.
pub const DEADLOCK_DETECTED: &str = "40P01";

/// An error that may mean Postgres aborted the transaction so that it can be run again.
pub trait Retryable {
    /// True for a serialization failure or a deadlock: the transaction rolled back, and running
    /// all of it again may succeed.
    fn is_retryable(&self) -> bool;
}

impl Retryable for sqlx::Error {
    fn is_retryable(&self) -> bool {
        self.as_database_error()
            .and_then(|e| e.code())
            .is_some_and(|code| code == SERIALIZATION_FAILURE || code == DEADLOCK_DETECTED)
    }
}

impl Retryable for DbError {
    fn is_retryable(&self) -> bool {
        match self {
            DbError::Sqlx(e) => e.is_retryable(),
            _ => false,
        }
    }
}

/// A transaction's isolation level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// Postgres's default: each statement sees what committed before it began.
    ReadCommitted,
    /// One snapshot for the whole transaction; a write to a row another transaction changed
    /// since fails with a serialization failure.
    RepeatableRead,
    Serializable,
}

impl Isolation {
    /// The `BEGIN` that opens a transaction at this level. The level is in the `BEGIN` itself, so
    /// a transaction costs no round trip for it: a `SET TRANSACTION` of its own was 270,165
    /// statements in a run of 43,074 tasks (`docs/measurements/lease.md`). READ COMMITTED is named
    /// too, though it is Postgres's default, so a server or role whose
    /// `default_transaction_isolation` differs doesn't change what the code was written for.
    fn begin_statement(self) -> &'static str {
        match self {
            Isolation::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED",
            Isolation::RepeatableRead => "BEGIN ISOLATION LEVEL REPEATABLE READ",
            Isolation::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE",
        }
    }
}

/// The future a transaction closure returns: it borrows the transaction for as long as it runs.
pub type TxFuture<'t, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 't>>;

/// How many times `Db::transaction` runs a closure that keeps failing to serialize.
pub const TRANSACTION_ATTEMPTS: u32 = 5;

/// How a component connects.
#[derive(Debug, Clone)]
pub struct DbConfig {
    options: PgConnectOptions,
    /// The component's name, which Postgres shows as the connections' `application_name`.
    pub component: String,
    pub max_connections: u32,
    /// How long a caller waits for a free connection before it gets an error.
    pub acquire_timeout: Duration,
    /// How long one statement may run before Postgres cancels it.
    pub statement_timeout: Duration,
    /// Settings each connection opens with, beside the statement timeout: a test's `role`.
    session: Vec<(String, String)>,
}

impl DbConfig {
    /// A config for `url`, such as `postgres://ace_rs:password@postgres:5432/ace_rs`, with the
    /// default limits.
    pub fn parse(url: &str, component: impl Into<String>) -> Result<Self, DbError> {
        Ok(DbConfig {
            options: url.parse().map_err(DbError::InvalidUrl)?,
            component: component.into(),
            max_connections: 10,
            acquire_timeout: Duration::from_secs(10),
            statement_timeout: Duration::from_secs(60),
            session: Vec::new(),
        })
    }

    /// The URL from `ACE_RS_DATABASE_URL`, with the default limits.
    pub fn from_env(component: impl Into<String>) -> Result<Self, DbError> {
        let url = std::env::var(URL_VAR).map_err(|_| DbError::NoUrl)?;
        DbConfig::parse(&url, component)
    }

    /// Parses a Postgres connection string or an AWS RDS / Aurora Secrets Manager JSON secret
    /// (`{"username","password","host","port","dbname","sslmode"}` or `{"url"}`/`{"uri"}`,
    /// PLAN.md 8.10, 0007 Q31).
    pub fn from_secret_value(raw: &str, component: impl Into<String>) -> Result<Self, DbError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DbError::Decode(
                "database credential secret is empty".to_owned(),
            ));
        }
        if !trimmed.starts_with('{') {
            return DbConfig::parse(trimmed, component);
        }
        #[derive(serde::Deserialize)]
        struct RdsSecret {
            url: Option<String>,
            uri: Option<String>,
            host: Option<String>,
            port: Option<u16>,
            username: Option<String>,
            password: Option<String>,
            #[serde(alias = "database")]
            dbname: Option<String>,
            sslmode: Option<String>,
        }
        let secret: RdsSecret = serde_json::from_str(trimmed)
            .map_err(|e| DbError::Decode(format!("database secret JSON: {e}")))?;
        if let Some(url) = secret.url.or(secret.uri) {
            return DbConfig::parse(url.trim(), component);
        }
        let host = secret
            .host
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| DbError::Decode("database secret JSON missing `host`".to_owned()))?;
        let username = secret
            .username
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| DbError::Decode("database secret JSON missing `username`".to_owned()))?;
        let password = secret
            .password
            .ok_or_else(|| DbError::Decode("database secret JSON missing `password`".to_owned()))?;
        let dbname = secret
            .dbname
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| DbError::Decode("database secret JSON missing `dbname`".to_owned()))?;
        let mut options = PgConnectOptions::new()
            .host(host.trim())
            .port(secret.port.unwrap_or(5432))
            .username(username.trim())
            .password(&password)
            .database(dbname.trim());
        if let Some(mode) = secret.sslmode.filter(|v| !v.trim().is_empty()) {
            let parsed = mode
                .trim()
                .parse::<sqlx::postgres::PgSslMode>()
                .map_err(|e| DbError::Decode(format!("invalid database sslmode {mode:?}: {e}")))?;
            options = options.ssl_mode(parsed);
        }
        Ok(DbConfig {
            options,
            component: component.into(),
            max_connections: 10,
            acquire_timeout: Duration::from_secs(10),
            statement_timeout: Duration::from_secs(60),
            session: Vec::new(),
        })
    }

    pub fn max_connections(mut self, max: u32) -> Self {
        self.max_connections = max;
        self
    }

    /// The same server and credentials, another database.
    pub fn database(mut self, name: &str) -> Self {
        self.options = self.options.database(name);
        self
    }

    /// Every connection opens as `role` (`SET ROLE`), so what it may do is what that role may: for a
    /// test of a role's grants, which needs no login made for it. A process that must not hold more
    /// than a role connects as a login that is a member of it, since a session can set its role back.
    #[cfg(feature = "testing")]
    pub fn role(mut self, role: &str) -> Self {
        self.session.push(("role".to_owned(), role.to_owned()));
        self
    }

    /// The database the config connects to.
    pub fn database_name(&self) -> Option<&str> {
        self.options.get_database()
    }

    /// The options each connection opens with.
    pub fn connect_options(&self) -> PgConnectOptions {
        let statement_timeout = self.statement_timeout.as_millis().to_string();
        let mut settings = vec![("statement_timeout", statement_timeout.as_str())];
        settings.extend(
            self.session
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str())),
        );
        self.options
            .clone()
            .application_name(&self.component)
            .options(settings)
    }
}

/// A component's connection pool, and its listener for notifications, which holds a connection of
/// its own outside the pool (`crate::notify`).
#[derive(Debug, Clone)]
pub struct Db {
    pool: PgPool,
    notifications: Notifications,
    /// The component name from `DbConfig::component`, logged on background transaction drain events.
    component: Arc<str>,
    /// Upper bound on draining a cancelled `BEGIN` (and rolling it back) in a background task.
    begin_drain_timeout: Duration,
}

impl Db {
    /// Builds the pool and opens its first connection, so a bad URL or an unreachable server
    /// fails here rather than at the first query.
    pub async fn connect(config: &DbConfig) -> Result<Db, DbError> {
        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .acquire_timeout(config.acquire_timeout)
            .connect_with(config.connect_options())
            .await?;
        let begin_drain_timeout = if config.statement_timeout.is_zero() {
            Duration::from_secs(60)
        } else {
            config
                .statement_timeout
                .saturating_add(Duration::from_secs(5))
        };
        Ok(Db {
            pool,
            notifications: Notifications::new(config.connect_options()),
            component: Arc::from(config.component.as_str()),
            begin_drain_timeout,
        })
    }

    /// Applies the migrations that haven't run. Each runs in its own transaction, so one that
    /// fails leaves no part of itself behind. Then attaches any missing `cache.results` partition
    /// indexes concurrently outside a transaction so existing partitions do not block live writes.
    pub async fn migrate(&self) -> Result<(), DbError> {
        MIGRATOR.run(&self.pool).await?;
        crate::cache::ensure_partition_indexes(self).await?;
        Ok(())
    }

    /// The pool, for reads that need no transaction.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The database's clock, `now()`: what a time compared with stored timestamps is read from,
    /// rather than the host's, which can disagree with it.
    pub async fn now(&self) -> Result<chrono::DateTime<chrono::Utc>, DbError> {
        Ok(sqlx::query_scalar!(r#"SELECT now() AS "now!""#)
            .fetch_one(&self.pool)
            .await?)
    }

    /// The listener every subscriber to a notification channel shares, on one connection outside
    /// the pool.
    pub fn notifications(&self) -> &Notifications {
        &self.notifications
    }

    /// Starts a transaction.
    pub async fn begin(&self) -> Result<Tx<'static>, DbError> {
        Ok(Tx {
            inner: self.begin_connection(None).await?,
            committed: Vec::new(),
            passes_begun: Vec::new(),
            outer: None,
        })
    }

    /// Acquires a pooled connection and begins a transaction on it without leaking an open
    /// Postgres transaction if the caller cancels the future mid-`BEGIN`.
    ///
    /// In sqlx 0.9.0, `PgTransactionManager::begin` sends `BEGIN` and awaits `ReadyForQuery`
    /// before raising `transaction_depth` to 1, while `Rollback::drop` and `Transaction::drop`
    /// only queue `ROLLBACK` when `transaction_depth > 0`. Dropping a begin future after `BEGIN`
    /// is flushed therefore returns the pooled connection still inside an open Postgres transaction
    /// (`TransactionStatus::Transaction`, `transaction_depth == 0`), so a later plain query runs
    /// inside it and the next `BEGIN ISOLATION LEVEL ...` fails with Postgres `25001`.
    ///
    /// Acquiring the connection first keeps cancellations during pool wait free of background
    /// tasks. Once `BEGIN` has been polled, dropping the wrapper before completion hands the
    /// in-flight future to a bounded background task so `begin` finishes and rolls the transaction
    /// back before the connection returns to the pool.
    async fn begin_connection(
        &self,
        statement: Option<&'static str>,
    ) -> Result<sqlx::Transaction<'static, Postgres>, DbError> {
        // bounded by the pool's acquire timeout (`DbConfig::acquire_timeout`)
        let conn = self.pool.acquire().await?;
        let fut = sqlx::Transaction::begin(conn, statement.map(SqlSafeStr::into_sql_str));
        Ok(CancelSafeBegin {
            fut: Some(fut),
            polled: false,
            component: Arc::clone(&self.component),
            statement: statement.unwrap_or("BEGIN"),
            drain_timeout: self.begin_drain_timeout,
        }
        .await?)
    }

    /// Runs `body` in a transaction at `isolation` and commits it. If a statement or the commit
    /// fails with a serialization failure or a deadlock, the transaction is rolled back and
    /// `body` runs again from its first statement, up to `TRANSACTION_ATTEMPTS` times in all;
    /// any other error is returned at once. `body` must have no effects outside the
    /// transaction that can't happen twice.
    ///
    /// ```text
    /// db.transaction(Isolation::ReadCommitted, |tx| Box::pin(async move {
    ///     queue::enqueue(tx, root, observable, "rdap_analyzer").await
    /// }))
    /// ```
    pub async fn transaction<'a, T, E, F>(&self, isolation: Isolation, mut body: F) -> Result<T, E>
    where
        // `&'t mut Tx<'a>` implies 'a outlives 't, which lets the closure's future borrow
        // whatever the caller lends it for 'a, such as `&self`
        F: for<'t> FnMut(&'t mut Tx<'a>) -> TxFuture<'t, T, E>,
        E: From<DbError> + Retryable + std::fmt::Display,
    {
        let mut attempt = 1;
        loop {
            let mut tx: Tx<'a> = Tx {
                inner: self
                    .begin_connection(Some(isolation.begin_statement()))
                    .await?,
                committed: Vec::new(),
                passes_begun: Vec::new(),
                outer: None,
            };
            let error = match body(&mut tx).await {
                Ok(value) => match tx.commit().await {
                    Ok(()) => return Ok(value),
                    Err(e) => E::from(e),
                },
                Err(e) => {
                    if let Err(rollback) = tx.rollback().await {
                        tracing::warn!("rolling back a failed transaction failed: {rollback}");
                    }
                    e
                }
            };
            if !error.is_retryable() || attempt >= TRANSACTION_ATTEMPTS {
                return Err(error);
            }
            tracing::info!(
                attempt,
                "the transaction failed to serialize; running it again: {error}"
            );
            // a short, growing pause, so the transactions that collided don't collide again
            tokio::time::sleep(Duration::from_millis(5 << attempt)).await;
            attempt += 1;
        }
    }

    /// The areas whose schemas exist, in name order.
    pub async fn areas(&self) -> Result<Vec<String>, DbError> {
        let names = sqlx::query_scalar!(
            r#"SELECT nspname AS "name!" FROM pg_catalog.pg_namespace
               WHERE nspname = ANY($1) ORDER BY nspname"#,
            AREAS as &[&str],
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(names)
    }

    /// Closes every connection, waiting for the ones in use to come back.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

type BeginFuture =
    Pin<Box<dyn Future<Output = Result<sqlx::Transaction<'static, Postgres>, sqlx::Error>> + Send>>;

/// Polls an in-flight `sqlx::Transaction::begin` inline on the happy path and drains it to a
/// rollback in a bounded background task if dropped after polling and before completion.
struct CancelSafeBegin {
    fut: Option<BeginFuture>,
    polled: bool,
    component: Arc<str>,
    statement: &'static str,
    drain_timeout: Duration,
}

impl Future for CancelSafeBegin {
    type Output = Result<sqlx::Transaction<'static, Postgres>, sqlx::Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.polled = true;
        let fut = self
            .fut
            .as_mut()
            .expect("CancelSafeBegin polled after completion");
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.fut = None;
                Poll::Ready(res)
            }
        }
    }
}

impl Drop for CancelSafeBegin {
    fn drop(&mut self) {
        if !self.polled {
            return;
        }
        let Some(fut) = self.fut.take() else {
            return;
        };
        let timeout = self.drain_timeout;
        let component = Arc::clone(&self.component);
        let statement = self.statement;
        // Outside a tokio runtime (such as during shutdown), no background drain can run;
        // dropping `fut` drops its connection and pool teardown closes it.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            tracing::warn!(
                component = %component,
                statement,
                "cancelled transaction begin dropped outside a tokio runtime; cannot drain"
            );
            return;
        };
        let span = tracing::Span::current();
        runtime.spawn(
            async move {
                match tokio::time::timeout(timeout, fut).await {
                    Ok(Ok(tx)) => match tokio::time::timeout(timeout, tx.rollback()).await {
                        Ok(Ok(())) => {
                            tracing::debug!(
                                component = %component,
                                statement,
                                "rolled back a transaction whose BEGIN was cancelled"
                            );
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(
                                component = %component,
                                statement,
                                error = &e as &dyn std::error::Error,
                                "rolling back a cancelled transaction begin failed"
                            );
                        }
                        Err(_) => {
                            tracing::error!(
                                component = %component,
                                statement,
                                timeout_secs = timeout.as_secs(),
                                "timed out rolling back a cancelled transaction begin"
                            );
                        }
                    },
                    Ok(Err(e)) => {
                        tracing::warn!(
                            component = %component,
                            statement,
                            error = &e as &dyn std::error::Error,
                            "cancelled transaction begin ended with an error"
                        );
                    }
                    Err(_) => {
                        tracing::error!(
                            component = %component,
                            statement,
                            timeout_secs = timeout.as_secs(),
                            "timed out draining a cancelled transaction begin"
                        );
                    }
                }
            }
            .instrument(span),
        );
    }
}

/// A transaction. `commit` consumes it; dropping it without a commit rolls back.
///
/// Functions that write take `&mut Tx`, so a write can only happen inside a transaction that
/// the caller ends.
pub struct Tx<'c> {
    inner: sqlx::Transaction<'c, Postgres>,
    /// What `after_commit` was given, in order.
    committed: Vec<AfterCommit>,
    /// The roots whose pass this transaction has begun and not completed since
    /// (`queue::begin_pass`), whose next `begin_pass` would write nothing.
    passes_begun: Vec<Uuid>,
    /// A savepoint's enclosing transaction, which takes the savepoint's lists when it commits.
    outer: Option<Outer<'c>>,
}

/// What a savepoint hands the transaction it is in when it commits.
struct Outer<'c> {
    committed: &'c mut Vec<AfterCommit>,
    passes_begun: &'c mut Vec<Uuid>,
}

/// What a transaction does once it has committed.
type AfterCommit = Box<dyn FnOnce() + Send>;

impl std::fmt::Debug for Tx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tx")
            .field("inner", &self.inner)
            .field("after_commit", &self.committed.len())
            .finish()
    }
}

impl Tx<'_> {
    /// Commits, then runs what `after_commit` was given, in the order it was given. A savepoint's
    /// commit hands its list to the transaction it is in, which runs it when that commits.
    pub async fn commit(self) -> Result<(), DbError> {
        let Tx {
            inner,
            committed,
            passes_begun,
            outer,
        } = self;
        inner.commit().await?;
        match outer {
            Some(outer) => {
                outer.committed.extend(committed);
                *outer.passes_begun = passes_begun;
            }
            None => committed.into_iter().for_each(|run| run()),
        }
        Ok(())
    }

    pub async fn rollback(self) -> Result<(), DbError> {
        Ok(self.inner.rollback().await?)
    }

    /// Runs `then` once this transaction has committed, and never if it rolls back, is dropped or
    /// fails to commit: for an effect outside the database that must match what was committed, such
    /// as the log record of a pass's end (`crate::metrics`). `Db::transaction` runs its closure
    /// again after a serialization failure, and what a failed attempt gave is dropped with it.
    /// `then` must not block: it runs on the committing task.
    pub fn after_commit(&mut self, then: impl FnOnce() + Send + 'static) {
        self.committed.push(Box::new(then));
    }

    /// The transaction's connection, to run a statement on.
    pub fn conn(&mut self) -> &mut PgConnection {
        &mut self.inner
    }

    /// A savepoint in this transaction: committing it keeps what it did, and dropping it or rolling it
    /// back undoes only that, so one step that fails needn't fail the whole transaction.
    pub async fn savepoint(&mut self) -> Result<Tx<'_>, DbError> {
        use sqlx::Acquire;
        Ok(Tx {
            inner: (&mut *self.inner).begin().await?,
            committed: Vec::new(),
            // what the transaction knows holds in the savepoint; what the savepoint learns holds
            // in the transaction only if it commits
            passes_begun: self.passes_begun.clone(),
            outer: Some(Outer {
                committed: &mut self.committed,
                passes_begun: &mut self.passes_begun,
            }),
        })
    }

    /// Runs `body` with each of `settings` (a Postgres setting's name and its value) in force, then
    /// gives each the value it had before, so the statements after it in this transaction run as
    /// they would have: for a planner setting one statement needs, such as `plan_cache_mode`.
    ///
    /// A setting is set as `SET LOCAL` sets it, so it never outlives the transaction, nor a
    /// savepoint that rolls back, and the pooled connection gets its own back whatever happens. The
    /// values before are given back when `body` fails too. When that can't be done, the error was
    /// a statement's, which leaves the transaction (or the savepoint) aborted: only a rollback can
    /// follow, and it takes the settings with it, so `body`'s error is what is returned.
    ///
    /// One statement sets them all and reads what they were, and one gives them back. A setting
    /// that doesn't exist yet, such as an extension's before its library is loaded, is given back
    /// as its default. A name given twice is given back its first value before.
    ///
    /// ```text
    /// tx.with_settings(&[("plan_cache_mode", "force_generic_plan")], |tx| Box::pin(async move {
    ///     Ok(sqlx::query!("…").fetch_all(tx.conn()).await?)
    /// })).await
    /// ```
    pub async fn with_settings<'a, T, E, F>(
        &'a mut self,
        settings: &[(&str, &str)],
        body: F,
    ) -> Result<T, E>
    where
        // `&'t mut &'a mut` implies 'a outlives 't, which lets the closure's future borrow what the
        // caller lends it for the call, as `Db::transaction`'s does
        F: for<'t> FnOnce(&'t mut &'a mut Self) -> TxFuture<'t, T, E>,
        E: From<DbError>,
    {
        let (names, values): (Vec<&str>, Vec<&str>) = settings.iter().copied().unzip();
        // a row's value before is read before it is set: a target list is evaluated in order
        let before: Vec<Option<String>> = sqlx::query!(
            r#"SELECT current_setting(s.name, true) AS before,
                      set_config(s.name, s.value, true) AS "set!"
               FROM unnest($1::text[], $2::text[]) s(name, value)"#,
            &names as &[&str],
            &values as &[&str],
        )
        .fetch_all(self.conn())
        .await
        .map_err(|e| E::from(e.into()))?
        .into_iter()
        .map(|row| row.before)
        .collect();
        let mut this = self;
        let result = body(&mut this).await;
        // in reverse, so a name given twice ends at its first value before; a null is its default
        let (names, before): (Vec<&str>, Vec<Option<String>>) =
            names.into_iter().zip(before).rev().unzip();
        let restored = sqlx::query!(
            "SELECT set_config(s.name, s.value, true)
             FROM unnest($1::text[], $2::text[]) s(name, value)",
            &names as &[&str],
            &before as &[Option<String>],
        )
        .fetch_all(this.conn())
        .await;
        match (result, restored) {
            (Ok(value), Ok(_)) => Ok(value),
            (Ok(_), Err(e)) => Err(E::from(e.into())),
            // a restore that failed left the transaction aborted, and its rollback undoes the
            // settings (above); the body's error is the one to report
            (Err(e), _) => Err(e),
        }
    }

    /// Whether this transaction began `root`'s pass and hasn't completed it since.
    pub(crate) fn pass_begun(&self, root: Uuid) -> bool {
        self.passes_begun.contains(&root)
    }

    /// Records that this transaction began `root`'s pass, or, with `begun` false, that it
    /// completed it.
    pub(crate) fn set_pass_begun(&mut self, root: Uuid, begun: bool) {
        self.passes_begun.retain(|r| *r != root);
        if begun {
            self.passes_begun.push(root);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn wait_for_idle(pool: &sqlx::PgPool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while (pool.size() as usize) > pool.num_idle() {
            assert!(
                std::time::Instant::now() < deadline,
                "checked-out connection never returned to pool"
            );
            tokio::task::yield_now().await;
        }
    }

    async fn cancel_on_nth_pending<F: Future>(fut: F, stop_on_pending: usize) -> bool {
        let mut fut = std::pin::pin!(fut);
        let mut pendings = 0usize;
        std::future::poll_fn(|cx| {
            if fut.as_mut().poll(cx).is_ready() {
                return Poll::Ready(true);
            }
            pendings += 1;
            if pendings >= stop_on_pending {
                return Poll::Ready(false);
            }
            Poll::Pending
        })
        .await
    }

    #[tokio::test]
    async fn cancelled_begin_drain_preserves_caller_span_and_fields() {
        let test_db = crate::testing::TestDb::new().await;
        let mut config = test_db.config().clone().max_connections(1);
        config.component = "lease-api-test".to_owned();
        let db = Db::connect(&config).await.expect("connects test pool");

        let logs = ace_testkit::LogCapture::this_thread();

        // Cancel `Db::transaction` mid-BEGIN inside a caller span and check the drain log.
        let mut saw_tx_drain = false;
        for stop_on_pending in 1..=16 {
            let _: i32 = sqlx::query_scalar("SELECT 1")
                .fetch_one(db.pool())
                .await
                .expect("warms pool");
            wait_for_idle(db.pool()).await;
            logs.clear();

            let finished = cancel_on_nth_pending(
                db.transaction(Isolation::RepeatableRead, |tx| {
                    Box::pin(async move {
                        let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(tx.conn()).await?;
                        Ok::<_, DbError>(())
                    })
                }),
                stop_on_pending,
            )
            .instrument(tracing::info_span!("lease_api", task = 42))
            .await;

            wait_for_idle(db.pool()).await;
            tokio::task::yield_now().await;
            if logs
                .text()
                .contains("rolled back a transaction whose BEGIN was cancelled")
            {
                let text = logs.text();
                assert!(text.contains("lease_api{task=42}"), "{text}");
                assert!(text.contains("component=lease-api-test"), "{text}");
                assert!(
                    text.contains(r#"statement="BEGIN ISOLATION LEVEL REPEATABLE READ""#),
                    "{text}"
                );
                saw_tx_drain = true;
                break;
            }
            if finished {
                break;
            }
        }
        assert!(
            saw_tx_drain,
            "expected a mid-BEGIN cancellation drain for Db::transaction"
        );

        // Cancel `Db::begin` mid-BEGIN and check the default `"BEGIN"` statement and span.
        let mut saw_begin_drain = false;
        for stop_on_pending in 1..=16 {
            let _: i32 = sqlx::query_scalar("SELECT 1")
                .fetch_one(db.pool())
                .await
                .expect("warms pool");
            wait_for_idle(db.pool()).await;
            logs.clear();

            let finished = cancel_on_nth_pending(db.begin(), stop_on_pending)
                .instrument(tracing::info_span!("lease_api", task = 43))
                .await;

            wait_for_idle(db.pool()).await;
            tokio::task::yield_now().await;
            if logs
                .text()
                .contains("rolled back a transaction whose BEGIN was cancelled")
            {
                let text = logs.text();
                assert!(text.contains("lease_api{task=43}"), "{text}");
                assert!(text.contains("component=lease-api-test"), "{text}");
                assert!(text.contains(r#"statement="BEGIN""#), "{text}");
                saw_begin_drain = true;
                break;
            }
            if finished {
                break;
            }
        }
        assert!(
            saw_begin_drain,
            "expected a mid-BEGIN cancellation drain for Db::begin"
        );
    }

    #[tokio::test]
    async fn cancelled_begin_logs_warn_when_in_flight_begin_errors() {
        let logs = ace_testkit::LogCapture::this_thread();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let mut begin = CancelSafeBegin {
            fut: Some(Box::pin(async move {
                rx.await.expect("test sends signal");
                Err(sqlx::Error::PoolClosed)
            })),
            polled: false,
            component: Arc::from("test-component"),
            statement: "BEGIN ISOLATION LEVEL READ COMMITTED",
            drain_timeout: Duration::from_secs(5),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut begin).poll(&mut cx).is_pending());
        tracing::info_span!("lease_api", task = 7).in_scope(|| drop(begin));

        tx.send(()).expect("drain task still holds receiver");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !logs
            .text()
            .contains("cancelled transaction begin ended with an error")
        {
            assert!(
                std::time::Instant::now() < deadline,
                "expected warn log, got: {}",
                logs.text()
            );
            tokio::task::yield_now().await;
        }
        let text = logs.text();
        assert!(
            text.contains("WARN")
                && text.contains("lease_api{task=7}")
                && text.contains("component=test-component")
                && text.contains(r#"statement="BEGIN ISOLATION LEVEL READ COMMITTED""#),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn cancelled_begin_logs_error_when_drain_times_out() {
        let logs = ace_testkit::LogCapture::this_thread();
        let mut begin = CancelSafeBegin {
            fut: Some(Box::pin(std::future::pending())),
            polled: false,
            component: Arc::from("test-component"),
            statement: "BEGIN",
            drain_timeout: Duration::from_secs(5),
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut begin).poll(&mut cx).is_pending());
        tracing::info_span!("lease_api", task = 8).in_scope(|| drop(begin));

        // Let the spawned drain task poll once and arm its timeout before advancing paused time.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;

        let text = logs.text();
        assert!(
            text.contains("ERROR")
                && text.contains("lease_api{task=8}")
                && text.contains("component=test-component")
                && text.contains(r#"statement="BEGIN""#)
                && text.contains("timed out draining a cancelled transaction begin")
                && text.contains("timeout_secs=5"),
            "{text}"
        );
    }

    #[test]
    fn cancelled_begin_dropped_outside_runtime_logs_warn() {
        let ((), logs) = ace_testkit::capture_logs(|| {
            let mut begin = CancelSafeBegin {
                fut: Some(Box::pin(std::future::pending())),
                polled: false,
                component: Arc::from("test-component"),
                statement: "BEGIN",
                drain_timeout: Duration::from_secs(5),
            };
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(Pin::new(&mut begin).poll(&mut cx).is_pending());
            drop(begin);
        });
        assert!(
            logs.contains("WARN")
                && logs.contains("component=test-component")
                && logs.contains(r#"statement="BEGIN""#)
                && logs.contains("cancelled transaction begin dropped outside a tokio runtime"),
            "{logs}"
        );
    }
}
