//! Integration tests for `ace_core::nrd`.

use std::time::{Duration, Instant};

use ace_core::db::{Db, DbError};
use ace_core::nrd::{self, Rebuild, Source};
use ace_core::testing::TestDb;

const DELETE_LOCK_KEY: i64 = 742_521;
const INSERT_LOCK_KEY: i64 = 742_522;
const SHORT_TIMEOUT: Duration = Duration::from_millis(150);

async fn show_statement_timeout(db: &Db) -> String {
    sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(db.pool())
        .await
        .expect("reads statement_timeout")
}

fn sqlstate(err: &DbError) -> Option<String> {
    match err {
        DbError::Sqlx(sqlx_err) => sqlx_err
            .as_database_error()
            .and_then(|db_err| db_err.code())
            .map(std::borrow::Cow::into_owned),
        _ => None,
    }
}

fn source(name: &str, etag: &str, row_count: i64) -> Source {
    Source {
        url: format!("https://feeds.example/{name}"),
        fetched_from: format!("https://feeds.example/{name}"),
        etag: Some(etag.to_owned()),
        last_modified: Some("Mon, 14 Dec 2026 00:00:00 GMT".to_owned()),
        content_length: Some(row_count * 20),
        row_count,
    }
}

async fn install_nrd_timeout_probes(db: &Db) {
    sqlx::raw_sql(
        r#"CREATE TABLE public.nrd_timeout_probe (
               id serial PRIMARY KEY,
               phase text NOT NULL,
               statement_timeout text NOT NULL
           );

           CREATE FUNCTION public.nrd_before_delete_probe() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               INSERT INTO public.nrd_timeout_probe (phase, statement_timeout)
               VALUES ('delete', current_setting('statement_timeout'));
               PERFORM pg_advisory_lock_shared(742521);
               PERFORM pg_advisory_unlock_shared(742521);
               RETURN NULL;
           END;
           $$;

           CREATE TRIGGER nrd_before_delete_probe
           BEFORE DELETE ON nrd.domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_before_delete_probe();

           CREATE FUNCTION public.nrd_before_insert_probe() RETURNS trigger
           LANGUAGE plpgsql AS $$
           BEGIN
               INSERT INTO public.nrd_timeout_probe (phase, statement_timeout)
               VALUES ('insert', current_setting('statement_timeout'));
               PERFORM pg_advisory_lock_shared(742522);
               PERFORM pg_advisory_unlock_shared(742522);
               RETURN NULL;
           END;
           $$;

           CREATE TRIGGER nrd_before_insert_probe
           BEFORE INSERT ON nrd.domains
           FOR EACH STATEMENT
           EXECUTE FUNCTION public.nrd_before_insert_probe();"#,
    )
    .execute(db.pool())
    .await
    .expect("installs NRD timeout probes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nrd_delete_uses_a_local_deadline() {
    let test_db = TestDb::new().await;
    let admin_db = test_db.db();

    // Seed an initial list so the rebuild clears populated rows.
    let initial_sources = vec![source("initial.txt", "\"v1\"", 2)];
    let mut seed = Rebuild::begin(admin_db).await.expect("begins seed rebuild");
    seed.add(&["old-a.example".to_owned(), "old-b.example".to_owned()])
        .await
        .expect("seeds domains");
    seed.commit("hash-v1", initial_sources.clone())
        .await
        .expect("commits seed rebuild");

    install_nrd_timeout_probes(admin_db).await;

    // Single-connection pool with a short session statement_timeout so every rebuild and follow-up
    // check reuses the exact same Postgres connection.
    let mut short_config = test_db.config().clone().max_connections(1);
    short_config.statement_timeout = SHORT_TIMEOUT;
    let short_db = Db::connect(&short_config)
        .await
        .expect("connects short-timeout pool");
    assert_eq!(show_statement_timeout(&short_db).await, "150ms");

    // 1. Hold the delete lock past the 150ms session timeout. Without a local delete deadline,
    //    PostgreSQL cancels `DELETE FROM nrd.domains` with SQLSTATE 57014. With the 5min local
    //    deadline, the delete survives until released, then restores 150ms before ingestion.
    let mut delete_holder = admin_db.begin().await.expect("begins delete holder");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DELETE_LOCK_KEY)
        .execute(delete_holder.conn())
        .await
        .expect("holds delete lock");

    let begin_db = short_db.clone();
    let begin_task = tokio::spawn(async move { Rebuild::begin(&begin_db).await });

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if begin_task.is_finished() {
            break;
        }
        let waited_past_session_timeout: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> pg_backend_pid()
                   AND wait_event_type = 'Lock'
                   AND query LIKE '%DELETE FROM nrd.domains%'
                   AND now() - query_start >= interval '350 milliseconds'
             )",
        )
        .fetch_one(admin_db.pool())
        .await
        .expect("checks pg_stat_activity");
        if waited_past_session_timeout {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for DELETE FROM nrd.domains to wait past the 150ms session timeout"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    delete_holder
        .rollback()
        .await
        .expect("releases delete lock");

    let mut rebuild = tokio::time::timeout(Duration::from_secs(30), begin_task)
        .await
        .expect("begin task completes within hang guard")
        .expect("begin task does not panic")
        .expect("DELETE FROM nrd.domains must survive past the short session timeout");

    let updated_sources = vec![source("updated.txt", "\"v2\"", 3)];
    rebuild
        .add(&[
            "new-a.example".to_owned(),
            "new-b.example".to_owned(),
            "new-c.example".to_owned(),
        ])
        .await
        .expect("ingests domains after delete");
    let committed = rebuild
        .commit("hash-v2", updated_sources.clone())
        .await
        .expect("commits rebuild");

    assert_eq!(committed.row_count, 3);
    assert_eq!(committed.config_hash, "hash-v2");
    assert_eq!(committed.sources, updated_sources);

    let recorded: Vec<(String, String)> =
        sqlx::query_as("SELECT phase, statement_timeout FROM public.nrd_timeout_probe ORDER BY id")
            .fetch_all(admin_db.pool())
            .await
            .expect("reads timeout probes");
    assert_eq!(
        recorded,
        vec![
            ("delete".to_owned(), "5min".to_owned()),
            ("insert".to_owned(), "150ms".to_owned()),
        ],
        "delete must run under 5min and restore the 150ms session timeout before ingestion"
    );
    assert_eq!(
        show_statement_timeout(&short_db).await,
        "150ms",
        "the same pooled connection must keep its 150ms timeout after commit"
    );
    assert_eq!(
        nrd::domains(admin_db).await.expect("reads domains"),
        vec!["new-a.example", "new-b.example", "new-c.example"]
    );

    // 2. Prove the restored 150ms timeout is enforced during ingestion (Rebuild::add) and that
    //    rolling back leaves the previous list and connection timeout intact.
    let mut insert_holder = admin_db.begin().await.expect("begins insert holder");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(INSERT_LOCK_KEY)
        .execute(insert_holder.conn())
        .await
        .expect("holds insert lock");

    let mut timed_out_rebuild = Rebuild::begin(&short_db)
        .await
        .expect("delete completes when unblocked");
    let ingest_err = tokio::time::timeout(
        Duration::from_secs(30),
        timed_out_rebuild.add(&["blocked.example".to_owned()]),
    )
    .await
    .expect("ingest timeout triggers within hang guard")
    .expect_err("ingestion must time out under the restored 150ms timeout");
    assert_eq!(
        sqlstate(&ingest_err).as_deref(),
        Some("57014"),
        "expected query_canceled (57014) during ingestion, got {ingest_err:?}"
    );
    drop(timed_out_rebuild);
    insert_holder
        .rollback()
        .await
        .expect("releases insert lock");

    assert_eq!(
        show_statement_timeout(&short_db).await,
        "150ms",
        "the same pooled connection must keep its 150ms timeout after an ingestion rollback"
    );
    assert_eq!(
        nrd::domains(admin_db).await.expect("reads domains"),
        vec!["new-a.example", "new-b.example", "new-c.example"]
    );
    let state = nrd::state(admin_db)
        .await
        .expect("reads state")
        .expect("state present");
    assert_eq!(state.row_count, 3);
    assert_eq!(state.config_hash, "hash-v2");
    assert_eq!(state.sources, updated_sources);

    // 3. Drop a rebuild after deleting and ingesting a partial feed (simulating a later feed
    //    failing); previous domains, count, and source metadata must remain intact, and the same
    //    pooled connection must retain 150ms.
    let mut aborted = Rebuild::begin(&short_db)
        .await
        .expect("begins rebuild that will abort");
    aborted.attempt().await.expect("starts savepoint");
    aborted
        .add(&["partial-only.example".to_owned()])
        .await
        .expect("adds partial feed");
    aborted.keep().await.expect("keeps first feed");
    drop(aborted);

    assert_eq!(
        show_statement_timeout(&short_db).await,
        "150ms",
        "the same pooled connection must keep its 150ms timeout after dropping an uncommitted rebuild"
    );
    assert_eq!(
        nrd::domains(admin_db).await.expect("reads domains"),
        vec!["new-a.example", "new-b.example", "new-c.example"]
    );
    let state = nrd::state(admin_db)
        .await
        .expect("reads state")
        .expect("state present");
    assert_eq!(state.row_count, 3);
    assert_eq!(state.config_hash, "hash-v2");
    assert_eq!(state.sources, updated_sources);

    // 4. Cancel DELETE FROM nrd.domains while blocked inside Rebuild::begin (simulating the 5min
    //    deadline firing): SQLSTATE 57014 must propagate, the transaction must roll back, the
    //    previous list must remain intact, and the pooled connection must keep 150ms.
    let mut cancel_holder = admin_db.begin().await.expect("begins cancel holder");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DELETE_LOCK_KEY)
        .execute(cancel_holder.conn())
        .await
        .expect("holds delete lock for cancellation");

    let cancel_db = short_db.clone();
    let cancel_task = tokio::spawn(async move { Rebuild::begin(&cancel_db).await });

    let cancel_deadline = Instant::now() + Duration::from_secs(30);
    let delete_pid: i32 = loop {
        assert!(
            !cancel_task.is_finished(),
            "Rebuild::begin exited before blocking on the delete lock"
        );
        let pid: Option<i32> = sqlx::query_scalar(
            "SELECT pid FROM pg_stat_activity
             WHERE datname = current_database()
               AND pid <> pg_backend_pid()
               AND wait_event_type = 'Lock'
               AND query LIKE '%DELETE FROM nrd.domains%'
             LIMIT 1",
        )
        .fetch_optional(admin_db.pool())
        .await
        .expect("finds blocked delete backend");
        if let Some(pid) = pid {
            break pid;
        }
        assert!(
            Instant::now() < cancel_deadline,
            "timed out waiting for DELETE FROM nrd.domains backend to block on lock"
        );
        // poll pg_stat_activity until the delete backend blocks on the advisory lock
        tokio::time::sleep(Duration::from_millis(20)).await;
    };

    let canceled: bool = sqlx::query_scalar("SELECT pg_cancel_backend($1)")
        .bind(delete_pid)
        .fetch_one(admin_db.pool())
        .await
        .expect("cancels delete backend");
    assert!(canceled, "pg_cancel_backend must signal the blocked delete");

    let cancel_err = tokio::time::timeout(Duration::from_secs(30), cancel_task)
        .await
        .expect("canceled begin completes within hang guard")
        .expect("canceled begin does not panic")
        .map(|_| ())
        .expect_err("canceled DELETE FROM nrd.domains must return an error");
    assert_eq!(
        sqlstate(&cancel_err).as_deref(),
        Some("57014"),
        "expected query_canceled (57014) when delete is canceled, got {cancel_err:?}"
    );
    cancel_holder
        .rollback()
        .await
        .expect("releases cancel lock");

    assert_eq!(
        show_statement_timeout(&short_db).await,
        "150ms",
        "the same pooled connection must keep its 150ms timeout after a canceled delete"
    );
    assert_eq!(
        nrd::domains(admin_db).await.expect("reads domains"),
        vec!["new-a.example", "new-b.example", "new-c.example"]
    );
    let state = nrd::state(admin_db)
        .await
        .expect("reads state")
        .expect("state present");
    assert_eq!(state.row_count, 3);
    assert_eq!(state.config_hash, "hash-v2");
    assert_eq!(state.sources, updated_sources);

    short_db.close().await;
}

#[tokio::test]
async fn nrd_delete_backend_termination_logs_rollback_failure_and_returns_delete_error() {
    let test_db = TestDb::new().await;
    let admin_db = test_db.db();

    let initial_sources = vec![source("initial.txt", "\"v1\"", 2)];
    let mut seed = Rebuild::begin(admin_db).await.expect("begins seed rebuild");
    seed.add(&["old-a.example".to_owned(), "old-b.example".to_owned()])
        .await
        .expect("seeds domains");
    seed.commit("hash-v1", initial_sources.clone())
        .await
        .expect("commits seed rebuild");

    install_nrd_timeout_probes(admin_db).await;

    let mut short_config = test_db.config().clone().max_connections(1);
    short_config.statement_timeout = SHORT_TIMEOUT;
    let short_db = Db::connect(&short_config)
        .await
        .expect("connects short-timeout pool");
    assert_eq!(show_statement_timeout(&short_db).await, "150ms");

    let mut holder = admin_db.begin().await.expect("begins delete holder");
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DELETE_LOCK_KEY)
        .execute(holder.conn())
        .await
        .expect("holds delete lock");

    let terminator_db = admin_db.clone();
    let terminate_task = tokio::spawn(async move {
        let deadline = Instant::now() + Duration::from_secs(30);
        let delete_pid: i32 = loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> pg_backend_pid()
                   AND wait_event_type = 'Lock'
                   AND query LIKE '%DELETE FROM nrd.domains%'
                 LIMIT 1",
            )
            .fetch_optional(terminator_db.pool())
            .await
            .expect("finds blocked delete backend");
            if let Some(pid) = pid {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for DELETE FROM nrd.domains backend to block on lock"
            );
            // poll pg_stat_activity until the delete backend blocks on the advisory lock
            tokio::time::sleep(Duration::from_millis(20)).await;
        };

        let terminated: bool = sqlx::query_scalar("SELECT pg_terminate_backend($1)")
            .bind(delete_pid)
            .fetch_one(terminator_db.pool())
            .await
            .expect("terminates delete backend");
        terminated
    });

    let logs = ace_testkit::LogCapture::this_thread();
    let begin_err = tokio::time::timeout(Duration::from_secs(30), Rebuild::begin(&short_db))
        .await
        .expect("terminated begin completes within hang guard")
        .map(|_| ())
        .expect_err("terminated DELETE FROM nrd.domains must return an error");
    let logged = logs.text();
    drop(logs);

    let terminated = tokio::time::timeout(Duration::from_secs(30), terminate_task)
        .await
        .expect("terminate helper completes within hang guard")
        .expect("terminate helper does not panic");
    assert!(
        terminated,
        "pg_terminate_backend must signal the blocked delete"
    );

    holder.rollback().await.expect("releases delete lock");

    assert_eq!(
        sqlstate(&begin_err).as_deref(),
        Some("57P01"),
        "expected admin_shutdown (57P01) from terminated delete, got {begin_err:?}"
    );
    assert!(
        logged.lines().any(|line| {
            line.contains("WARN")
                && line.contains("rolling back failed NRD rebuild transaction failed")
        }),
        "expected rollback-failure warning log, got:\n{logged}"
    );

    assert_eq!(
        show_statement_timeout(&short_db).await,
        "150ms",
        "reconnected 1-connection pool must keep its 150ms timeout"
    );
    assert_eq!(
        nrd::domains(&short_db)
            .await
            .expect("reads domains through reconnected pool"),
        vec!["old-a.example", "old-b.example"]
    );
    let state = nrd::state(&short_db)
        .await
        .expect("reads state through reconnected pool")
        .expect("state present");
    assert_eq!(state.row_count, 2);
    assert_eq!(state.config_hash, "hash-v1");
    assert_eq!(state.sources, initial_sources);

    short_db.close().await;
}
