//! Compare history before calling sqlx. Its runner creates the tracking table and
//! would apply a missing migration in the middle of an otherwise newer schema.

use std::time::Duration;

use serde::Serialize;
use sqlx::PgConnection;
use sqlx::migrate::Migrate;
use tokio::time::timeout;

use super::{Db, DbError, MIGRATOR, latest_migration};
use crate::{cache, queue};

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Empty,
    Upgrade,
    Invalid,
    Maintenance,
    Ready,
}

#[derive(Debug, Serialize)]
struct Migration {
    version: i64,
    checksum: String,
}

#[derive(Debug, Serialize)]
struct Applied {
    version: i64,
    checksum: String,
    success: bool,
    expected: Option<String>,
    issue: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct Status {
    target: i64,
    applied: Vec<Applied>,
    pending: Vec<Migration>,
    maintenance: Vec<String>,
    pub state: State,
}

impl Db {
    /// Check history and maintenance in one read-only snapshot.
    pub async fn schema_status(&self) -> Result<Status, DbError> {
        timeout(Duration::from_secs(75), async {
            let mut tx = self.begin().await?;
            sqlx::raw_sql(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;
                           SET LOCAL lock_timeout = '5s'",
            )
            .execute(tx.conn())
            .await?;
            let status = inspect(tx.conn()).await?;
            tx.commit().await?;
            Ok(status)
        })
        .await
        .map_err(|_| timed_out("inspection"))?
    }

    /// Hold the sqlx session lock through both maintenance steps. PostgreSQL
    /// counts repeated acquisitions, so sqlx releasing its own leaves ours held.
    /// Detach before taking it. Dropping this connection releases every lock
    /// even on cancellation, and no caller inherits a changed session timeout.
    pub async fn migrate(&self) -> Result<(), DbError> {
        // Bounded by DbConfig::acquire_timeout.
        let mut conn = self.pool().acquire().await?.detach();
        let mut stage = "lock";
        let result = timeout(Duration::from_secs(3600), async {
            sqlx::raw_sql(
                "SET search_path = public; SET lock_timeout = '5s';
                           SET statement_timeout = '60s'",
            )
            .execute(&mut conn)
            .await?;
            // Bounded by the session's five-second lock_timeout and the outer timeout.
            conn.lock().await?;
            stage = "history";
            if inspect(&mut conn).await?.state == State::Invalid {
                return Err(DbError::Decode("invalid migration history".into()));
            }
            stage = "sql";
            MIGRATOR.run_direct(None, &mut conn, false).await?;
            stage = "cache_indexes";
            cache::ensure_partition_indexes(&mut conn).await?;
            stage = "task_depth";
            queue::ensure_task_depth(&mut conn).await?;
            stage = "readiness";
            if inspect(&mut conn).await?.state != State::Ready {
                return Err(DbError::Decode("unfinished maintenance".into()));
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| Err(timed_out("migration")));
        result.map_err(|source| DbError::MigrationStage {
            stage,
            source: Box::new(source),
        })
    }
}

fn timed_out(operation: &'static str) -> DbError {
    sqlx::Error::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, operation)).into()
}

async fn inspect(conn: &mut PgConnection) -> Result<Status, DbError> {
    // The table may not exist on the target, even when it exists at build time.
    let (exists, initialized): (bool, bool) = sqlx::query_as(
        "SELECT to_regclass('public._sqlx_migrations') IS NOT NULL,
                EXISTS(SELECT FROM pg_catalog.pg_namespace WHERE nspname IN ('analysis','queue','store'))"
    )
    .fetch_one(&mut *conn)
    .await?;
    let rows: Vec<(i64, Vec<u8>, bool)> = if exists {
        sqlx::query_as(
            "SELECT version, checksum, success FROM public._sqlx_migrations
                        ORDER BY version LIMIT $1",
        )
        .bind(latest_migration() + 1)
        .fetch_all(&mut *conn)
        .await?
    } else {
        Vec::new()
    };
    let mut applied = Vec::new();
    let mut invalid = rows.is_empty() && initialized;
    for (version, checksum, success) in rows {
        let expected = MIGRATOR.iter().find(|m| m.version == version);
        let issue = match expected {
            None => Some("unknown"),
            Some(_) if !success => Some("failed"),
            Some(m) if m.checksum.as_ref() != checksum.as_slice() => Some("checksum"),
            Some(_) if version != applied.len() as i64 + 1 => Some("gap"),
            Some(_) => None,
        };
        invalid |= issue.is_some();
        applied.push(Applied {
            version,
            checksum: hex::encode(checksum),
            success,
            expected: expected.map(|m| hex::encode(&m.checksum)),
            issue,
        });
    }
    let pending: Vec<_> = MIGRATOR
        .iter()
        .filter(|m| !applied.iter().any(|a| a.version == m.version && a.success))
        .map(|m| Migration {
            version: m.version,
            checksum: hex::encode(&m.checksum),
        })
        .collect();
    let mut maintenance = Vec::new();
    if applied.iter().any(|a| a.version == 109 && a.success) {
        maintenance.extend(
            cache::invalid_parent_indexes(conn)
                .await?
                .into_iter()
                .map(|idx| format!("cache.{idx}")),
        );
    }
    // The concurrent index is the completion marker. The backfill runs before
    // index creation and the trigger covers all subsequent inserts.
    if applied.iter().any(|a| a.version == 114 && a.success)
        && queue::task_depth_index_valid(conn).await? != Some(true)
    {
        maintenance.push("queue.tasks_pending_depth".into());
    }
    let state = if invalid {
        State::Invalid
    } else if applied.is_empty() {
        State::Empty
    } else if !pending.is_empty() {
        State::Upgrade
    } else if !maintenance.is_empty() {
        State::Maintenance
    } else {
        State::Ready
    };
    Ok(Status {
        target: latest_migration(),
        applied,
        pending,
        maintenance,
        state,
    })
}
