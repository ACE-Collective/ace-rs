//! Compare history before calling sqlx. Its runner creates the tracking table and
//! would apply a missing migration in the middle of an otherwise newer schema.

use std::time::Duration;

use serde::Serialize;
use sqlx::PgConnection;
use sqlx::migrate::Migrate;
use tokio::time::timeout;

use super::compatibility::Compatibility;
use super::{Db, DbError, MIGRATOR};
use crate::{cache, queue};

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Empty,
    Upgrade,
    Ahead,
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
    compatibility: Compatibility,
    target: i64,
    applied: Vec<Applied>,
    pending: Vec<Migration>,
    maintenance: Vec<String>,
    #[serde(skip)]
    queue_indexes: Vec<QueueIndex>,
    pub state: State,
}

impl Status {
    fn last_version(&self) -> i64 {
        self.applied
            .iter()
            .rfind(|a| a.success)
            .map_or(0, |a| a.version)
    }

    fn first_issue(&self) -> Option<(i64, &'static str)> {
        self.applied
            .iter()
            .find_map(|a| a.issue.map(|issue| (a.version, issue)))
    }

    /// A readable history can still have pending migrations. Check every
    /// component of the process against the same inspected snapshot.
    pub fn supports(&self, clients: &[&str]) -> bool {
        !clients.is_empty()
            && self.maintenance.is_empty()
            && matches!(self.state, State::Ready | State::Upgrade | State::Ahead)
            && clients
                .iter()
                .all(|name| self.compatibility.supports(name, self.last_version()))
    }

    pub fn require_clients(self, clients: &[&str]) -> Result<(), DbError> {
        if self.supports(clients) {
            return Ok(());
        }
        tracing::error!(?clients, "database client compatibility check failed");
        self.not_ready()
    }

    pub fn require_ready(self) -> Result<(), DbError> {
        if self.state == State::Ready {
            return Ok(());
        }
        self.not_ready()
    }

    fn not_ready(self) -> Result<(), DbError> {
        tracing::error!(
            state = ?self.state,
            target = self.target,
            applied = self.last_version(),
            issue = ?self.first_issue(),
            indexes = ?self.maintenance,
            "schema is not ready"
        );
        Err(DbError::NotReady(Box::new(self)))
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} target={} applied={}",
            self.state,
            self.target,
            self.last_version()
        )?;
        if let Some((version, issue)) = self.first_issue() {
            write!(f, ", {issue} at version {version}")?;
        } else if self.state == State::Invalid {
            write!(f, ", missing migration history")?;
        }
        if !self.maintenance.is_empty() {
            write!(f, ", unfinished indexes {}", self.maintenance.join(", "))?;
        }
        Ok(())
    }
}

impl Db {
    /// Check history and maintenance in one read-only snapshot.
    pub async fn schema_status(&self) -> Result<Status, DbError> {
        self.inspect_build(Compatibility::build()).await
    }

    pub(super) async fn inspect_build(
        &self,
        compatibility: Compatibility,
    ) -> Result<Status, DbError> {
        timeout(Duration::from_secs(75), async {
            let mut tx = self.begin().await?;
            sqlx::raw_sql(
                "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY;
                           SET LOCAL lock_timeout = '5s'",
            )
            .execute(tx.conn())
            .await?;
            let status = inspect(tx.conn(), compatibility).await?;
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
            let before = inspect(&mut conn, Compatibility::build()).await?;
            if matches!(before.state, State::Invalid | State::Ahead) {
                return before.require_ready();
            }
            stage = "queue_indexes";
            for index in &before.queue_indexes {
                index.repair(&mut conn).await?;
            }
            stage = "sql";
            MIGRATOR.run_direct(None, &mut conn, false).await?;
            if !before.pending.is_empty() {
                tracing::info!(
                    previous = before.last_version(),
                    target = before.target,
                    "applied database migrations"
                );
            }
            stage = "cache_indexes";
            cache::ensure_partition_indexes(&mut conn).await?;
            stage = "task_depth";
            queue::ensure_task_depth(&mut conn).await?;
            stage = "readiness";
            inspect(&mut conn, Compatibility::build())
                .await?
                .require_ready()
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

// A failed CREATE INDEX CONCURRENTLY can leave an invalid index. The next
// IF NOT EXISTS skips it, even if sqlx has yet to record that migration.
#[derive(Debug)]
struct QueueIndex {
    version: i64,
    name: String,
    collision: bool,
    present: bool,
    applied: bool,
}

impl QueueIndex {
    async fn repair(&self, conn: &mut PgConnection) -> Result<(), DbError> {
        if self.collision {
            return Err(DbError::Decode(format!(
                "{} belongs to another object",
                self.name
            )));
        }
        if self.present {
            tracing::warn!(index = %self.name, "dropping invalid queue index");
            // Only names built from the fixed VALUES list below enter this statement.
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "DROP INDEX CONCURRENTLY {}",
                self.name
            )))
            .execute(&mut *conn)
            .await?;
        }
        // Leave pending migrations to sqlx. These four migrations each contain
        // only the index build, so the same SQL repairs a recorded build.
        if self.applied {
            let migration = MIGRATOR
                .iter()
                .find(|m| m.version == self.version)
                .expect("embedded queue index migration");
            sqlx::raw_sql(migration.sql.clone()).execute(conn).await?;
        }
        Ok(())
    }
}

async fn inspect(conn: &mut PgConnection, compatibility: Compatibility) -> Result<Status, DbError> {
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
        .bind(compatibility.checksums().len() as i64 + 1)
        .fetch_all(&mut *conn)
        .await?
    } else {
        Vec::new()
    };
    let mut applied = Vec::new();
    let mut invalid = rows.is_empty() && initialized;
    for (version, checksum, success) in rows {
        let expected = compatibility.checksums().get(&version);
        let checksum = hex::encode(checksum);
        let issue = match expected {
            None => Some("unknown"),
            Some(_) if !success => Some("failed"),
            Some(m) if m != &checksum => Some("checksum"),
            Some(_) if version != applied.len() as i64 + 1 => Some("gap"),
            Some(_) => None,
        };
        invalid |= issue.is_some();
        applied.push(Applied {
            version,
            checksum,
            success,
            expected: expected.cloned(),
            issue,
        });
    }
    let pending: Vec<_> = MIGRATOR
        .iter()
        .take_while(|m| m.version <= compatibility.target())
        .filter(|m| !applied.iter().any(|a| a.version == m.version && a.success))
        .map(|m| Migration {
            version: m.version,
            checksum: hex::encode(&m.checksum),
        })
        .collect();
    let queue_indexes = sqlx::query_as!(QueueIndex,
        r#"WITH needed(version, tbl) AS (
              VALUES (103::bigint,'tasks'),(104,'actions'),(105,'commands'),(107,'scans')
           )
           SELECT v.version AS "version!", 'queue.' || v.tbl || '_sqs_unsent' AS "name!",
                  c.oid IS NOT NULL AND t.relname::text IS DISTINCT FROM v.tbl AS "collision!",
                  c.oid IS NOT NULL AS "present!", v.version <= $1 AS "applied!"
           FROM needed v
           LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = 'queue'
           LEFT JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relname=v.tbl || '_sqs_unsent'
           LEFT JOIN pg_catalog.pg_index i ON i.indexrelid=c.oid
           LEFT JOIN pg_catalog.pg_class t ON t.oid=i.indrelid AND t.relnamespace=n.oid
           WHERE (v.version <= $1 OR c.oid IS NOT NULL)
             AND (i.indisvalid IS NOT TRUE OR t.relname::text IS DISTINCT FROM v.tbl)
           ORDER BY v.version"#,
        applied.last().map_or(0, |a| a.version),
    ).fetch_all(&mut *conn).await?;
    let mut maintenance: Vec<_> = queue_indexes.iter().map(|i| i.name.clone()).collect();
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
    } else if applied
        .last()
        .is_some_and(|row| row.version > compatibility.target())
    {
        State::Ahead
    } else if !pending.is_empty() {
        State::Upgrade
    } else if !maintenance.is_empty() {
        State::Maintenance
    } else {
        State::Ready
    };
    Ok(Status {
        target: compatibility.target(),
        compatibility,
        applied,
        pending,
        maintenance,
        queue_indexes,
        state,
    })
}
