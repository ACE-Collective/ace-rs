use std::time::Duration;

use ace_core::db::{URL_VAR, latest_migration};
use ace_core::testing::TestDb;
use serde_json::Value;
use tokio::process::Command;

fn ace(test: &TestDb) -> Command {
    let mut url = url::Url::parse(&std::env::var(URL_VAR).unwrap()).unwrap();
    url.set_path(test.name());
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ace"));
    cmd.env_clear()
        .env(URL_VAR, url.as_str())
        .kill_on_drop(true);
    cmd
}

async fn db(cmd: &mut Command, args: &[&str], code: i32) -> Value {
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        cmd.arg("db").args(args).arg("--json").output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains("sensitive-row"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains("sensitive-row"));
    assert_eq!(
        out.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("one JSON document")
}

#[tokio::test]
async fn status_leaves_an_empty_database_empty() {
    let test = TestDb::empty().await.unwrap();
    let report = db(
        ace(&test).env("ACE_RS_OBSERVABLE_TYPES", "/missing/types.yaml"),
        &["status"],
        0,
    )
    .await;
    assert_eq!(
        db(&mut ace(&test), &["verify"], 1).await["schema"]["state"],
        "empty"
    );
    assert_eq!(report["version"], 1);
    assert_eq!(report["schema"]["state"], "empty");
    assert_eq!(report["schema"]["target"], latest_migration());
    assert_eq!(report["schema"]["pending"][0]["version"], 1);
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('public._sqlx_migrations') IS NULL")
            .fetch_one(test.db().pool())
            .await
            .unwrap()
    );
    assert_eq!(
        db(&mut ace(&test), &["migrate"], 0).await["schema"]["state"],
        "ready"
    );
}

#[tokio::test]
async fn upgrades_a_populated_schema_and_resumes_interrupted_maintenance() {
    let test = TestDb::empty().await.unwrap();
    let pool = test.db().pool();
    ace_core::db::MIGRATOR.run_to(2, pool).await.unwrap();
    sqlx::query(
        "INSERT INTO analysis.roots (id,analysis_mode,description,event_time_source)
                  VALUES (gen_random_uuid(),'analysis','sensitive-row','unset')",
    )
    .execute(pool)
    .await
    .unwrap();
    let status = db(&mut ace(&test), &["status"], 0).await;
    assert_eq!(status["schema"]["state"], "upgrade");
    assert_eq!(status["schema"]["applied"][1]["version"], 2);
    assert_eq!(status["schema"]["pending"][0]["version"], 3);
    assert!(
        !status["schema"]["applied"][0]["checksum"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    // Force the next migration to fail. Removing the conflict lets the same job resume.
    sqlx::query("CREATE TABLE store.objects (id bigint)")
        .execute(pool)
        .await
        .unwrap();
    let failed = db(&mut ace(&test), &["migrate"], 1).await;
    assert_eq!(failed["failed_stage"], "sql");
    sqlx::query("DROP TABLE store.objects")
        .execute(pool)
        .await
        .unwrap();
    let migrated = db(
        ace(&test).env("ACE_RS_MIGRATION_MODE", "verify"),
        &["migrate"],
        0,
    )
    .await;
    assert_eq!(migrated["schema"]["state"], "ready");
    assert_eq!(migrated["schema"]["pending"], serde_json::json!([]));
    let before: Vec<i64> =
        sqlx::query_scalar("SELECT execution_time FROM public._sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .unwrap();

    sqlx::raw_sql(
        "DROP INDEX queue.tasks_pending_depth; DROP INDEX cache.results_id_idx;
                   CREATE INDEX results_id_idx ON ONLY cache.results (id)",
    )
    .execute(pool)
    .await
    .unwrap();
    let unfinished = db(&mut ace(&test), &["status"], 0).await;
    assert_eq!(unfinished["schema"]["state"], "maintenance");
    assert_eq!(
        unfinished["schema"]["maintenance"],
        serde_json::json!(["cache.results_id_idx", "queue.tasks_pending_depth"])
    );
    let resumed = db(&mut ace(&test), &["migrate"], 0).await;
    assert_eq!(resumed["schema"]["state"], "ready");
    let after: Vec<i64> =
        sqlx::query_scalar("SELECT execution_time FROM public._sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .unwrap();
    assert_eq!(after, before);
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT description FROM analysis.roots")
            .fetch_one(pool)
            .await
            .unwrap(),
        "sensitive-row"
    );
}

fn inspector(test: &TestDb) -> Command {
    let mut url = url::Url::parse(&std::env::var(URL_VAR).unwrap()).unwrap();
    url.set_path(test.name());
    url.query_pairs_mut()
        .append_pair("options[role]", "ace_rs_ai")
        .append_pair("options[default_transaction_read_only]", "on");
    let mut cmd = ace(test);
    cmd.env(URL_VAR, url.as_str())
        .env("ACE_RS_MIGRATION_MODE", "verify");
    cmd
}

#[tokio::test]
async fn verify_mode_catches_unfinished_maintenance_before_any_caller_runs() {
    let test = TestDb::new().await;
    let pool = test.db().pool();
    sqlx::query("DROP INDEX queue.tasks_pending_depth")
        .execute(pool)
        .await
        .unwrap();
    let before = db(&mut inspector(&test), &["status"], 0).await;
    assert_eq!(before["schema"]["state"], "maintenance");
    for args in [
        &["serve", "--mode", "core"][..],
        &["serve"],
        &["serve", "--mode", "web"],
        &["serve-ai"],
        &["user", "create-first", "alice"],
        &["remediation", "backfill-coverage"],
    ] {
        let out = tokio::time::timeout(
            Duration::from_secs(90),
            inspector(&test).args(args).output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("schema is not ready") && stderr.contains("Maintenance"),
            "{args:?}: {stderr}"
        );
    }
    let refused = db(&mut inspector(&test), &["verify"], 1).await;
    assert_eq!(refused["failed_stage"], "maintenance");
    assert_eq!(db(&mut ace(&test), &["status"], 0).await, before);

    let invalid = db(
        ace(&test).env("ACE_RS_MIGRATION_MODE", "typo"),
        &["migrate"],
        1,
    )
    .await;
    assert_eq!(invalid["failed_stage"], "configuration");
    assert_eq!(db(&mut ace(&test), &["status"], 0).await, before);
    let automatic = tokio::time::timeout(
        Duration::from_secs(120),
        ace(&test)
            .args(["remediation", "backfill-coverage"])
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        automatic.status.success(),
        "{}",
        String::from_utf8_lossy(&automatic.stderr)
    );
    assert_eq!(
        db(&mut inspector(&test), &["verify"], 0).await["schema"]["state"],
        "ready"
    );
}

#[tokio::test]
async fn rejects_failed_unknown_divergent_or_incomplete_history_without_writes() {
    let test = TestDb::new().await;
    sqlx::raw_sql("UPDATE public._sqlx_migrations SET success=false WHERE version=1;
        UPDATE public._sqlx_migrations SET checksum='bad',description='sensitive-row' WHERE version=2;
        DELETE FROM public._sqlx_migrations WHERE version=3;
        UPDATE public._sqlx_migrations SET version=999999 WHERE version=5")
        .execute(test.db().pool()).await.unwrap();
    let before = db(&mut inspector(&test), &["status"], 1).await;
    assert_eq!(before["failed_stage"], "history");
    assert_eq!(before["schema"]["state"], "invalid");
    let entries = before["schema"]["applied"].as_array().unwrap();
    assert_eq!(entries[0]["issue"], "failed");
    assert_eq!(entries[1]["issue"], "checksum");
    assert_ne!(entries[1]["checksum"], entries[1]["expected"]);
    assert_eq!(entries[2]["issue"], "gap");
    assert_eq!(entries.last().unwrap()["issue"], "unknown");
    for action in ["migrate", "verify"] {
        assert_eq!(
            db(&mut ace(&test), &[action], 1).await["failed_stage"],
            "history"
        );
    }
    assert_eq!(db(&mut ace(&test), &["status"], 1).await, before);

    let failed = db(
        ace(&test).env(
            URL_VAR,
            "postgres://sensitive-row:sensitive-row@localhost:bad-port/test",
        ),
        &["status"],
        1,
    )
    .await;
    assert_eq!(failed["version"], 1);
    assert_eq!(failed["failed_stage"], "configuration");
}

#[tokio::test]
async fn permissions_include_inheritance_and_strict_coverage() {
    let test = std::sync::Arc::new(TestDb::new().await);
    let pool = test.db().pool();
    let prefix = test.name();
    // All identifiers come from TestDb's fixed prefix and numeric suffixes.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("
        CREATE ROLE {prefix}_web;
        CREATE ROLE {prefix}_scheduler;
        CREATE ROLE {prefix}_reader;
        CREATE ROLE {prefix}_reports;
        GRANT {prefix}_reader TO {prefix}_reports;
        GRANT USAGE ON SCHEMA workspace_metrics TO {prefix}_reader, {prefix}_web, {prefix}_scheduler;
        GRANT SELECT ON workspace_metrics.events TO {prefix}_reader;
        GRANT INSERT, SELECT ON workspace_metrics.events TO {prefix}_web;
        GRANT SELECT, INSERT(token,expires_at), UPDATE(alias,expires_at) ON workspace_metrics.linkage TO {prefix}_web;
        GRANT SELECT(id,expires_at), DELETE, UPDATE(expires_at) ON workspace_metrics.events TO {prefix}_scheduler;
        GRANT SELECT(token,expires_at), DELETE, UPDATE(expires_at) ON workspace_metrics.linkage TO {prefix}_scheduler;")))
        .execute(pool).await.unwrap();
    // Reclaim cluster-wide roles even if the child fails an assertion.
    let child = test.clone();
    let checks = tokio::spawn(async move {
        let web = format!("web={}_web", child.name());
        let cleanup = format!("scheduler={}_scheduler", child.name());
        let reporting = format!("reporting={}_reports", child.name());
        let full = [
            "verify",
            "--role",
            "ai=ace_rs_ai",
            "--role",
            &reporting,
            "--require-complete",
        ];
        let valid = db(&mut inspector(&child), &full, 0).await;
        assert_eq!(valid["roles"]["ai"]["coverage"], "complete");
        assert_eq!(valid["roles"]["reporting"]["coverage"], "complete");
        let mixed = [
            "verify",
            "--role",
            &web,
            "--role",
            &cleanup,
            "--role",
            "core=ace_rs_ai",
            "--role",
            "collectors=ace_rs_ai",
            "--role",
            "hunts=ace_rs_ai",
            "--require-complete",
        ];
        let normal = &mixed[..mixed.len() - 1];
        let partial = db(&mut inspector(&child), normal, 0).await;
        for service in ["web", "scheduler"] {
            assert_eq!(partial["roles"][service]["coverage"], "partial");
            assert_eq!(
                partial["roles"][service]["checks"],
                serde_json::json!(["workspace_metrics"])
            );
        }
        for service in ["core", "collectors", "hunts"] {
            assert_eq!(partial["roles"][service]["coverage"], "unchecked");
            assert_eq!(partial["roles"][service]["checks"], serde_json::json!([]));
        }
        assert_eq!(
            db(&mut inspector(&child), &mixed, 1).await["failed_stage"],
            "coverage"
        );
        assert_eq!(
            db(&mut inspector(&child), &["verify", "--require-complete"], 1).await["failed_stage"],
            "coverage"
        );

        let name = child.name();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "
            REVOKE UPDATE(expires_at) ON workspace_metrics.linkage FROM {name}_scheduler;
            GRANT SELECT(token) ON workspace_metrics.linkage TO {name}_reader;
            REVOKE USAGE ON SCHEMA ai FROM ace_rs_ai;"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
        for strict in [false, true] {
            let mut args = vec![
                "verify",
                "--role",
                &cleanup,
                "--role",
                &reporting,
                "--role",
                "ai=ace_rs_ai",
            ];
            if strict {
                args.push("--require-complete");
            }
            let denied = db(&mut inspector(&child), &args, 1).await;
            assert_eq!(denied["failed_stage"], "privileges");
            assert_eq!(
                denied["roles"]["scheduler"]["missing"],
                serde_json::json!(["UPDATE on workspace_metrics.linkage.expires_at"])
            );
            assert_eq!(
                denied["roles"]["reporting"]["forbidden"],
                serde_json::json!(["SELECT on workspace_metrics.linkage"])
            );
            assert_eq!(
                denied["roles"]["ai"]["missing"],
                serde_json::json!(["USAGE on ai"])
            );
        }
        for args in [
            &["verify", "--role", "core=no_such_test_role"][..],
            &["verify", "--role", "other=ace_rs_ai"],
            &["verify", "--role", "web="],
            &["verify", "--role", &web, "--role", &web],
        ] {
            assert_eq!(
                db(&mut inspector(&child), args, 1).await["failed_stage"],
                "mapping"
            );
        }
    })
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "
        DROP OWNED BY {prefix}_web,{prefix}_scheduler,{prefix}_reader,{prefix}_reports;
        DROP ROLE {prefix}_web,{prefix}_scheduler,{prefix}_reader,{prefix}_reports;"
    )))
    .execute(pool)
    .await
    .unwrap();
    checks.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_competing_migrator_times_out_then_retries_and_holds_the_lock_through_maintenance() {
    use sqlx::migrate::Migrate;
    let test = TestDb::new().await;
    let pool = test.db().pool();
    sqlx::query("DROP INDEX queue.tasks_pending_depth")
        .execute(pool)
        .await
        .unwrap();
    // Bounded by the pool acquire timeout.
    let mut holder = pool.acquire().await.unwrap().detach();
    tokio::time::timeout(Duration::from_secs(30), holder.lock())
        .await
        .unwrap()
        .unwrap();
    let failed = db(&mut ace(&test), &["migrate"], 1).await;
    assert_eq!(failed["failed_stage"], "lock");
    assert_eq!(failed["sqlstate"], "55P03");
    holder.unlock().await.unwrap();

    // Hold the pre-existing task depth lock so we can inspect the job between
    // the SQL migrations and index creation.
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(0x0ace_7a5c_0114_i64)
        .execute(&mut holder)
        .await
        .unwrap();
    let observe = async {
        let held = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(held) = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT FROM pg_locks l WHERE l.pid = a.pid
                                    AND l.locktype='advisory' AND l.granted)
                     FROM pg_stat_activity a
                     WHERE a.datname=current_database() AND a.application_name='ace-db'
                       AND a.wait_event='advisory'",
                )
                .fetch_optional(pool)
                .await
                .unwrap()
                {
                    break held;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(holder);
        assert!(held, "sqlx lock released before task depth was ready");
    };
    let mut cli = ace(&test);
    let (retry, ()) = tokio::join!(db(&mut cli, &["migrate"], 0), observe);
    assert_eq!(retry["schema"]["state"], "ready");
}
