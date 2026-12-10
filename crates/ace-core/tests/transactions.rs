//! PLAN.md 2.13: a write goes through a transaction value that rolls back when dropped, and the
//! retry helper reruns the whole transaction closure on a serialization failure, never part of
//! it (ace3 #1084).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ace_core::db::{Db, DbError, Isolation, Retryable, TRANSACTION_ATTEMPTS};
use ace_core::testing::TestDb;

async fn scratch_tables(test_db: &TestDb) {
    sqlx::raw_sql(
        "CREATE TABLE analysis.counter (id integer PRIMARY KEY, n integer NOT NULL);
         INSERT INTO analysis.counter VALUES (1, 0);
         CREATE TABLE analysis.statements (attempt integer, statement text);",
    )
    .execute(test_db.db().pool())
    .await
    .expect("creates the scratch tables");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serialization_failure_reruns_every_statement_of_the_transaction() {
    let test_db = TestDb::new().await;
    scratch_tables(&test_db).await;
    let db = test_db.db();
    let attempts = AtomicU32::new(0);
    // what the closure ran, attempt by attempt, whether or not it was committed
    let ran: Mutex<Vec<(u32, &str)>> = Mutex::default();
    let after: Arc<Mutex<Vec<u32>>> = Arc::default();

    let read = db
        .transaction(Isolation::RepeatableRead, |tx| {
            let (attempts, ran, after) = (&attempts, &ran, &after);
            Box::pin(async move {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let step = |statement| ran.lock().expect("the log").push((attempt, statement));
                // what an attempt asks for after its commit happens only for the one that commits
                let after = after.clone();
                tx.after_commit(move || after.lock().expect("the list").push(attempt));

                sqlx::query("INSERT INTO analysis.statements VALUES ($1, 'insert')")
                    .bind(attempt as i32)
                    .execute(tx.conn())
                    .await?;
                step("insert");
                // the first read fixes the transaction's snapshot
                let n: i32 = sqlx::query_scalar("SELECT n FROM analysis.counter WHERE id = 1")
                    .fetch_one(tx.conn())
                    .await?;
                sqlx::query("INSERT INTO analysis.statements VALUES ($1, 'read')")
                    .bind(attempt as i32)
                    .execute(tx.conn())
                    .await?;
                step("read");
                if attempt == 1 {
                    // another transaction changes the row and commits in between
                    sqlx::query("UPDATE analysis.counter SET n = n + 100 WHERE id = 1")
                        .execute(db.pool())
                        .await?;
                }
                // writing the row the other transaction changed fails to serialize the first
                // time
                let updated = sqlx::query("UPDATE analysis.counter SET n = $1 + 1 WHERE id = 1")
                    .bind(n)
                    .execute(tx.conn())
                    .await;
                step(if updated.is_ok() {
                    "update"
                } else {
                    "update failed"
                });
                updated?;
                sqlx::query("INSERT INTO analysis.statements VALUES ($1, 'update')")
                    .bind(attempt as i32)
                    .execute(tx.conn())
                    .await?;
                Ok::<_, DbError>(n)
            })
        })
        .await
        .expect("commits on the second attempt");

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        *after.lock().expect("the list"),
        [2],
        "after_commit ran for the attempt that committed, and not for the one rolled back"
    );
    assert_eq!(
        *ran.lock().expect("the log"),
        [
            (1, "insert"),
            (1, "read"),
            (1, "update failed"),
            (2, "insert"),
            (2, "read"),
            (2, "update"),
        ]
    );
    // the second attempt read the other transaction's write, and its update is the one kept
    assert_eq!(read, 100);
    let n: i32 = sqlx::query_scalar("SELECT n FROM analysis.counter WHERE id = 1")
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(n, 101);
    // every statement of the first attempt rolled back; all of the second's committed
    let committed: Vec<(i32, String)> = sqlx::query_as(
        "SELECT attempt, statement FROM analysis.statements ORDER BY attempt, statement",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        committed,
        [
            (2, "insert".to_owned()),
            (2, "read".to_owned()),
            (2, "update".to_owned())
        ]
    );
}

#[tokio::test]
async fn other_errors_are_not_retried_and_retries_are_bounded() {
    let test_db = TestDb::new().await;
    scratch_tables(&test_db).await;
    let db = test_db.db();

    let runs = AtomicU32::new(0);
    let error = db
        .transaction(Isolation::ReadCommitted, |tx| {
            let runs = &runs;
            Box::pin(async move {
                runs.fetch_add(1, Ordering::SeqCst);
                // a duplicate key: not a serialization failure
                sqlx::query("INSERT INTO analysis.counter VALUES (1, 0)")
                    .execute(tx.conn())
                    .await?;
                Ok::<_, DbError>(())
            })
        })
        .await
        .expect_err("fails");
    assert!(!error.is_retryable());
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    let runs = AtomicU32::new(0);
    let error = db
        .transaction(Isolation::ReadCommitted, |tx| {
            let runs = &runs;
            Box::pin(async move {
                runs.fetch_add(1, Ordering::SeqCst);
                sqlx::query("INSERT INTO analysis.statements VALUES (0, 'always fails')")
                    .execute(tx.conn())
                    .await?;
                // what Postgres raises when it aborts a transaction to serialize it
                sqlx::raw_sql(
                    "DO $$ BEGIN RAISE EXCEPTION 'forced' USING ERRCODE = 'serialization_failure'; END $$",
                )
                .execute(tx.conn())
                .await?;
                Ok::<_, DbError>(())
            })
        })
        .await
        .expect_err("gives up");
    assert!(error.is_retryable());
    assert_eq!(runs.load(Ordering::SeqCst), TRANSACTION_ATTEMPTS);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.statements")
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(left, 0, "nothing from the failed attempts was committed");
}

#[tokio::test]
async fn dropping_a_transaction_without_committing_rolls_it_back() {
    let test_db = TestDb::new().await;
    scratch_tables(&test_db).await;
    // one connection, so the read below gets the connection the transaction used
    let db = Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("connects");
    {
        let mut tx = db.begin().await.expect("begins");
        sqlx::query("UPDATE analysis.counter SET n = 7 WHERE id = 1")
            .execute(tx.conn())
            .await
            .expect("updates");
        // a failed statement aborts the transaction; the value can still only be dropped,
        // committed or rolled back, so the connection never goes back stuck
        assert!(
            sqlx::query("SELECT nope FROM analysis.counter")
                .execute(tx.conn())
                .await
                .is_err()
        );
    }
    // the next caller gets the same connection, back to clean
    let n: i32 = sqlx::query_scalar("SELECT n FROM analysis.counter WHERE id = 1")
        .fetch_one(db.pool())
        .await
        .expect("reads on a clean connection");
    assert_eq!(n, 0);
}

/// `Tx::after_commit`: what it's given runs once the transaction has committed, in order, and never
/// for one that was rolled back, dropped or failed to commit. A savepoint's runs when the transaction
/// around it commits, and not at all when the savepoint or that transaction is undone.
#[tokio::test]
async fn after_commit_runs_only_once_the_transaction_has_committed() {
    let test_db = TestDb::new().await;
    scratch_tables(&test_db).await;
    let db = test_db.db();
    let ran: Arc<Mutex<Vec<&str>>> = Arc::default();
    let note = |what: &'static str| {
        let ran = ran.clone();
        move || ran.lock().expect("the list").push(what)
    };
    let seen = || std::mem::take(&mut *ran.lock().expect("the list"));

    let mut tx = db.begin().await.expect("begins");
    tx.after_commit(note("first"));
    tx.after_commit(note("second"));
    assert!(seen().is_empty(), "nothing runs before the commit");
    tx.commit().await.expect("commits");
    assert_eq!(seen(), ["first", "second"]);

    let mut tx = db.begin().await.expect("begins");
    tx.after_commit(note("rolled back"));
    tx.rollback().await.expect("rolls back");
    {
        let mut tx = db.begin().await.expect("begins");
        tx.after_commit(note("dropped"));
    }
    assert!(
        seen().is_empty(),
        "a transaction that didn't commit runs nothing"
    );

    // a commit that fails: the deferred constraint is checked at the commit, which refuses it
    sqlx::raw_sql(
        "CREATE TABLE analysis.late (id integer PRIMARY KEY,
            other integer REFERENCES analysis.counter (id) DEFERRABLE INITIALLY DEFERRED)",
    )
    .execute(db.pool())
    .await
    .expect("creates");
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("INSERT INTO analysis.late VALUES (1, 999)")
        .execute(tx.conn())
        .await
        .expect("inserts, unchecked until the commit");
    tx.after_commit(note("a commit that failed"));
    assert!(tx.commit().await.is_err());
    assert!(seen().is_empty(), "a commit that failed runs nothing");

    // savepoints: one committed, one rolled back, one dropped, then the transaction commits
    let mut tx = db.begin().await.expect("begins");
    tx.after_commit(note("outer, before"));
    let mut kept = tx.savepoint().await.expect("a savepoint");
    kept.after_commit(note("the kept savepoint"));
    kept.commit().await.expect("releases");
    assert!(
        seen().is_empty(),
        "a savepoint's commit runs nothing by itself"
    );
    let mut undone = tx.savepoint().await.expect("a savepoint");
    undone.after_commit(note("the undone savepoint"));
    undone.rollback().await.expect("rolls back");
    {
        let mut dropped = tx.savepoint().await.expect("a savepoint");
        dropped.after_commit(note("the dropped savepoint"));
    }
    tx.after_commit(note("outer, after"));
    tx.commit().await.expect("commits");
    assert_eq!(
        seen(),
        ["outer, before", "the kept savepoint", "outer, after"]
    );

    // a kept savepoint in a transaction that rolls back runs nothing
    let mut tx = db.begin().await.expect("begins");
    let mut kept = tx.savepoint().await.expect("a savepoint");
    kept.after_commit(note("kept, then undone with the transaction"));
    kept.commit().await.expect("releases");
    tx.rollback().await.expect("rolls back");
    assert!(seen().is_empty());
}

/// A transaction runs at the level it asks for, which its `BEGIN` sets with no statement of its own
/// (`docs/measurements/lease.md`), and a connection's default doesn't change it.
#[tokio::test]
async fn a_transaction_runs_at_the_level_it_asks_for() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    for (isolation, level) in [
        (Isolation::ReadCommitted, "read committed"),
        (Isolation::RepeatableRead, "repeatable read"),
        (Isolation::Serializable, "serializable"),
    ] {
        let read = db
            .transaction(isolation, |tx| {
                Box::pin(async move {
                    let set: String =
                        sqlx::query_scalar("SELECT current_setting('transaction_isolation')")
                            .fetch_one(tx.conn())
                            .await?;
                    Ok::<_, DbError>(set)
                })
            })
            .await
            .expect("the transaction runs");
        assert_eq!(read, level, "{isolation:?}");
    }
    // the test database's default, which every new connection to it takes
    sqlx::raw_sql(
        "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET default_transaction_isolation = serializable',
                                    current_database()); END $$",
    )
    .execute(db.pool())
    .await
    .expect("sets the database's default");
    let fresh = Db::connect(test_db.config()).await.expect("connects");
    let default: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(fresh.pool())
        .await
        .expect("reads the default");
    assert_eq!(default, "serializable");
    let read = fresh
        .transaction(Isolation::ReadCommitted, |tx| {
            Box::pin(async move {
                let set: String =
                    sqlx::query_scalar("SELECT current_setting('transaction_isolation')")
                        .fetch_one(tx.conn())
                        .await?;
                Ok::<_, DbError>(set)
            })
        })
        .await
        .expect("the transaction runs");
    fresh.close().await;
    assert_eq!(read, "read committed");
}

/// What `Tx::with_settings`' tests set: a planner setting and a timeout.
const SETTINGS: &[(&str, &str)] = &[
    ("plan_cache_mode", "force_generic_plan"),
    ("statement_timeout", "7s"),
];

/// `plan_cache_mode` and `statement_timeout` as a statement on `conn` sees them.
async fn settings(conn: &mut sqlx::PgConnection) -> (String, String) {
    sqlx::query_as(
        "SELECT current_setting('plan_cache_mode'), current_setting('statement_timeout')",
    )
    .fetch_one(conn)
    .await
    .expect("reads the settings")
}

/// The settings of the pool's connection, outside any transaction.
async fn pooled(db: &Db) -> (String, String) {
    settings(&mut db.pool().acquire().await.expect("a connection")).await
}

/// A pool of one connection to the test's database, so every transaction reuses it.
async fn one_connection(test_db: &TestDb) -> Db {
    Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("connects")
}

/// A transaction on `db` whose own settings differ from the connection's, as `takes::held`'s caller's
/// may.
async fn begun(db: &Db) -> ace_core::db::Tx<'static> {
    let mut tx = db.begin().await.expect("begins");
    sqlx::raw_sql(
        "SET LOCAL plan_cache_mode = force_custom_plan; SET LOCAL statement_timeout = '9s'",
    )
    .execute(tx.conn())
    .await
    .expect("sets the transaction's own");
    tx
}

fn transactions_own() -> (String, String) {
    ("force_custom_plan".to_owned(), "9s".to_owned())
}

#[tokio::test]
async fn a_statement_runs_under_its_settings_and_the_transaction_gets_its_own_back() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;
    let connections = pooled(&db).await;
    let mut tx = begun(&db).await;
    let seen = tx
        .with_settings(SETTINGS, |tx| {
            Box::pin(async move { Ok::<_, DbError>(settings(tx.conn()).await) })
        })
        .await
        .expect("runs");
    assert_eq!(seen, ("force_generic_plan".to_owned(), "7s".to_owned()));
    assert_eq!(settings(tx.conn()).await, transactions_own());
    // a name given twice: the last value holds, and the first value before is given back
    let seen = tx
        .with_settings(
            &[
                ("plan_cache_mode", "force_generic_plan"),
                ("plan_cache_mode", "auto"),
            ],
            |tx| Box::pin(async move { Ok::<_, DbError>(settings(tx.conn()).await) }),
        )
        .await
        .expect("runs");
    assert_eq!(seen.0, "auto");
    assert_eq!(settings(tx.conn()).await, transactions_own());
    tx.commit().await.expect("commits");
    // the pooled connection's own, for the next transaction to take it
    assert_eq!(pooled(&db).await, connections);
}

#[tokio::test]
async fn a_setting_that_didnt_exist_is_given_back_as_its_default() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;
    let mut tx = begun(&db).await;
    let read = "SELECT current_setting('ace_test.unknown', true)";
    let before: Option<String> = sqlx::query_scalar(read)
        .fetch_one(tx.conn())
        .await
        .expect("reads it");
    assert_eq!(before, None, "never set on this connection");
    let seen: Option<String> = tx
        .with_settings(&[("ace_test.unknown", "on")], |tx| {
            Box::pin(async move {
                Ok::<_, DbError>(sqlx::query_scalar(read).fetch_one(tx.conn()).await?)
            })
        })
        .await
        .expect("runs");
    assert_eq!(seen.as_deref(), Some("on"));
    // a placeholder reset to its default reads empty, as an extension's setting is before its
    // library loads
    let after: Option<String> = sqlx::query_scalar(read)
        .fetch_one(tx.conn())
        .await
        .expect("reads it");
    assert_eq!(after.as_deref(), Some(""));
    tx.commit().await.expect("commits");
    // an extension's setting before its library is loaded, as pgvector's are on a new connection,
    // which the body loads: given back as the extension's default, a value it accepts
    let mut tx = db.begin().await.expect("begins");
    let read = "SELECT current_setting('hnsw.ef_search', true)";
    let before: Option<String> = sqlx::query_scalar(read)
        .fetch_one(tx.conn())
        .await
        .expect("reads it");
    assert_eq!(before, None, "pgvector isn't loaded on this connection yet");
    let seen: Option<String> = tx
        .with_settings(&[("hnsw.ef_search", "100")], |tx| {
            Box::pin(async move {
                sqlx::query("SELECT '[1]'::vector")
                    .execute(tx.conn())
                    .await?;
                Ok::<_, DbError>(sqlx::query_scalar(read).fetch_one(tx.conn()).await?)
            })
        })
        .await
        .expect("runs, and gives the setting back");
    assert_eq!(seen.as_deref(), Some("100"));
    let after: Option<String> = sqlx::query_scalar(read)
        .fetch_one(tx.conn())
        .await
        .expect("reads it");
    assert_eq!(after.as_deref(), Some("40"), "pgvector's default");
    tx.commit().await.expect("commits");
}

#[tokio::test]
async fn a_body_that_fails_gives_its_error_and_the_settings_back() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;
    let mut tx = begun(&db).await;
    // an error of the body's own, which leaves the transaction able to go on
    let failed = tx
        .with_settings(SETTINGS, |_| {
            Box::pin(async move { Err::<(), _>(DbError::Decode("the body's own".to_owned())) })
        })
        .await;
    assert!(
        matches!(&failed, Err(DbError::Decode(what)) if what == "the body's own"),
        "{failed:?}"
    );
    assert_eq!(settings(tx.conn()).await, transactions_own());
    tx.commit().await.expect("commits");
}

#[tokio::test]
async fn a_statement_that_fails_gives_its_own_error_and_the_rollback_takes_the_settings() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;
    let connections = pooled(&db).await;
    let mut tx = begun(&db).await;
    // a statement's error aborts the transaction, so the settings can't be given back: the
    // division's error is returned, not the one the restore met
    let failed = tx
        .with_settings(SETTINGS, |tx| {
            Box::pin(async move {
                sqlx::query("SELECT 1 / 0").execute(tx.conn()).await?;
                Ok::<_, DbError>(())
            })
        })
        .await;
    let code = match &failed {
        Err(DbError::Sqlx(e)) => e.as_database_error().and_then(|e| e.code()),
        _ => None,
    };
    assert_eq!(code.as_deref(), Some("22012"), "{failed:?}");
    tx.rollback().await.expect("rolls back");
    assert_eq!(pooled(&db).await, connections);
}

#[tokio::test]
async fn a_savepoint_that_rolls_back_leaves_the_transactions_settings() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;
    let mut tx = begun(&db).await;
    // the settings set in a savepoint whose body fails, and the savepoint rolled back
    let mut savepoint = tx.savepoint().await.expect("a savepoint");
    let failed = savepoint
        .with_settings(SETTINGS, |tx| {
            Box::pin(async move {
                sqlx::query("SELECT 1 / 0").execute(tx.conn()).await?;
                Ok::<_, DbError>(())
            })
        })
        .await;
    assert!(failed.is_err());
    savepoint
        .rollback()
        .await
        .expect("rolls the savepoint back");
    assert_eq!(settings(tx.conn()).await, transactions_own());
    // a body that rolls back a savepoint of its own, then goes on
    let seen = tx
        .with_settings(SETTINGS, |tx| {
            Box::pin(async move {
                let mut inner = tx.savepoint().await?;
                let failed = sqlx::query("SELECT 1 / 0").execute(inner.conn()).await;
                assert!(failed.is_err());
                inner.rollback().await?;
                Ok::<_, DbError>(settings(tx.conn()).await)
            })
        })
        .await
        .expect("runs");
    assert_eq!(seen, ("force_generic_plan".to_owned(), "7s".to_owned()));
    assert_eq!(settings(tx.conn()).await, transactions_own());
    tx.commit().await.expect("commits");
}

#[tokio::test]
async fn a_retried_transaction_starts_from_the_connections_settings() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;
    let connections = pooled(&db).await;
    let attempts = AtomicU32::new(0);
    // what each attempt saw when it began
    let began: Mutex<Vec<(String, String)>> = Mutex::default();
    db.transaction(Isolation::ReadCommitted, |tx| {
        let (attempts, began) = (&attempts, &began);
        Box::pin(async move {
            let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
            let seen = settings(tx.conn()).await;
            began.lock().expect("the list").push(seen);
            tx.with_settings(SETTINGS, |tx| {
                Box::pin(async move {
                    if attempt == 1 {
                        // a serialization failure, under the settings, aborts the first attempt
                        sqlx::raw_sql(
                            "DO $$ BEGIN RAISE EXCEPTION 'collided' USING ERRCODE = '40001'; END $$",
                        )
                        .execute(tx.conn())
                        .await?;
                    }
                    Ok::<_, DbError>(())
                })
            })
            .await
        })
    })
    .await
    .expect("the second attempt commits");
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        began.into_inner().expect("the list"),
        [connections.clone(), connections]
    );
}

/// Waits until the single-connection pool's background `return_to_pool` task has released its
/// connection back into the idle queue, so the next `acquire` does not yield on the pool
/// semaphore before sending `ping` and `BEGIN`.
async fn wait_for_idle(pool: &sqlx::PgPool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while pool.num_idle() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "connection never returned to idle pool"
        );
        tokio::task::yield_now().await;
    }
}

/// Polls `fut` until it yields `Poll::Pending` `stop_on_pending` times, then drops it (or returns
/// `true` if it completed before that many yields).
async fn cancel_on_nth_pending<F: std::future::Future>(fut: F, stop_on_pending: usize) -> bool {
    let mut fut = std::pin::pin!(fut);
    let mut pendings = 0usize;
    std::future::poll_fn(|cx| {
        if fut.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(true);
        }
        pendings += 1;
        if pendings >= stop_on_pending {
            return std::task::Poll::Ready(false);
        }
        std::task::Poll::Pending
    })
    .await
}

#[tokio::test]
async fn cancelling_db_transaction_at_any_await_leaves_no_open_transaction() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;

    // Dropping an unpolled transaction future leaves the pool clean.
    drop(db.transaction(Isolation::RepeatableRead, |tx| {
        Box::pin(async move {
            let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(tx.conn()).await?;
            Ok::<_, DbError>(())
        })
    }));

    let mut cancelled = 0usize;
    let mut completed = false;
    for stop_on_pending in 1..=16 {
        // Warm the single pooled connection and wait for it to become idle so every cancellation
        // point starts from the same state (0 semaphore yields, then ping, then BEGIN, then body).
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(db.pool())
            .await
            .expect("warms pool");
        wait_for_idle(db.pool()).await;

        let finished = cancel_on_nth_pending(
            db.transaction(Isolation::RepeatableRead, |tx| {
                Box::pin(async move {
                    sqlx::raw_sql("SET TRANSACTION READ ONLY")
                        .execute(tx.conn())
                        .await?;
                    let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(tx.conn()).await?;
                    Ok::<_, DbError>(())
                })
            }),
            stop_on_pending,
        )
        .await;
        if !finished {
            cancelled += 1;
        }

        // A plain pool query runs on the reused connection (as auth and permission lookups do
        // between requests). If the connection returned still inside an open transaction, this
        // query executes inside it and makes the next `BEGIN ISOLATION LEVEL ...` fail with
        // Postgres 25001.
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(db.pool())
            .await
            .unwrap_or_else(|e| {
                panic!("plain query after cancel at pending #{stop_on_pending}: {e}")
            });

        db.transaction(Isolation::ReadCommitted, |tx| {
            Box::pin(async move {
                let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(tx.conn()).await?;
                Ok::<_, DbError>(())
            })
        })
        .await
        .unwrap_or_else(|e| {
            panic!("Db::transaction after cancel at pending #{stop_on_pending}: {e}")
        });

        wait_for_idle(db.pool()).await;
        let idle_in_tx: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database()
               AND state = 'idle in transaction'",
        )
        .fetch_one(test_db.db().pool())
        .await
        .expect("queries pg_stat_activity");
        assert_eq!(
            idle_in_tx, 0,
            "connection left idle in transaction after cancel at pending #{stop_on_pending}"
        );

        if finished {
            completed = true;
            break;
        }
    }

    assert!(
        cancelled > 0,
        "expected at least one cancellation point to run"
    );
    assert!(completed, "expected transaction to finish within 16 polls");
}

#[tokio::test]
async fn cancelling_db_begin_at_any_await_leaves_no_open_transaction() {
    let test_db = TestDb::new().await;
    let db = one_connection(&test_db).await;

    // Dropping an unpolled begin future leaves the pool clean.
    drop(db.begin());

    let mut cancelled = 0usize;
    let mut completed = false;
    for stop_on_pending in 1..=16 {
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(db.pool())
            .await
            .expect("warms pool");
        wait_for_idle(db.pool()).await;

        let finished = cancel_on_nth_pending(db.begin(), stop_on_pending).await;
        if !finished {
            cancelled += 1;
        }

        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(db.pool())
            .await
            .unwrap_or_else(|e| {
                panic!("plain query after begin cancel at pending #{stop_on_pending}: {e}")
            });

        db.transaction(Isolation::RepeatableRead, |tx| {
            Box::pin(async move {
                let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(tx.conn()).await?;
                Ok::<_, DbError>(())
            })
        })
        .await
        .unwrap_or_else(|e| {
            panic!("Db::transaction after begin cancel at pending #{stop_on_pending}: {e}")
        });

        wait_for_idle(db.pool()).await;
        let idle_in_tx: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database()
               AND state = 'idle in transaction'",
        )
        .fetch_one(test_db.db().pool())
        .await
        .expect("queries pg_stat_activity");
        assert_eq!(
            idle_in_tx, 0,
            "connection left idle in transaction after begin cancel at pending #{stop_on_pending}"
        );

        if finished {
            completed = true;
            break;
        }
    }

    assert!(
        cancelled > 0,
        "expected at least one cancellation point to run"
    );
    assert!(completed, "expected begin to finish within 16 polls");
}
