use std::time::Duration;

use ace_core::db::{URL_VAR, latest_migration};
use ace_core::testing::TestDb;
use serde_json::Value;
use tokio::process::Command;

fn ace(test: &TestDb) -> Command {
    command(test, |_| {})
}

fn command(test: &TestDb, configure: impl FnOnce(&mut url::Url)) -> Command {
    let mut url = url::Url::parse(&std::env::var(URL_VAR).unwrap()).unwrap();
    url.set_path(test.name());
    configure(&mut url);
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
    let report: Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    let stderr = String::from_utf8(out.stderr).unwrap();
    if code == 1 {
        let stage = report["failed_stage"].as_str().unwrap();
        assert!(stderr.contains(&format!("failed at {stage}")), "{stderr}");
        if let Some(target) = report["schema"]["target"].as_i64()
            && report["schema"]["state"] != "ready"
        {
            assert!(stderr.contains(&format!("target={target}")), "{stderr}");
        }
        for key in [
            "category",
            "sqlstate",
            "migration",
            "client",
            "client_position",
            "reason",
        ] {
            if !report[key].is_null() {
                let value = report[key]
                    .as_str()
                    .map_or_else(|| report[key].to_string(), str::to_owned);
                assert!(stderr.contains(&format!("{key}={value}")), "{stderr}");
            }
        }
    }
    report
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
    let refused = db(&mut ace(&test), &["verify", "--client", "web"], 1).await;
    assert_eq!(refused["failed_stage"], "history");
    assert_eq!(refused["reason"], "incompatible_schema");
    assert_eq!(refused["client"], "web");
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
    assert_eq!(failed["migration"], 3);
    assert_eq!(failed["sqlstate"], "42P07");
    assert_eq!(failed["category"], "database");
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
    inspect_as(test, "ace_rs_ai")
}

fn inspect_as(test: &TestDb, role: &str) -> Command {
    let mut cmd = command(test, |url| {
        url.query_pairs_mut()
            .append_pair("options[role]", role)
            .append_pair("options[default_transaction_read_only]", "on");
    });
    cmd.env("ACE_RS_MIGRATION_MODE", "verify");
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
        &[
            "root",
            "normal-form",
            "00000000-0000-0000-0000-000000000000",
        ],
        &["remediation", "backfill-coverage"],
    ] {
        let stderr = failed_start(&mut inspector(&test), args).await;
        assert!(
            stderr.contains("queue.tasks_pending_depth"),
            "{args:?}: {stderr}"
        );
        assert!(
            stderr.contains(&format!("target={}", latest_migration())),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("applied={}", latest_migration())),
            "{stderr}"
        );
        assert!(
            stderr.contains("schema is not ready") && stderr.contains("Maintenance"),
            "{args:?}: {stderr}"
        );
    }
    let report = std::env::temp_dir().join(test.name());
    for args in [
        &["alert-automation", "list"][..],
        &["svs", "coverage", "status"],
        &["svs", "catalog", "status"],
        &["svs", "yara", "prune", "--dry-run"],
        &[
            "compare",
            "--samples",
            "../../samples",
            "--trees",
            "../../tools/ace3/trees",
            "--report",
            report.to_str().unwrap(),
            "--api",
            "http://127.0.0.1:0",
        ],
    ] {
        let stderr = failed_start(inspector(&test).env("ACE_RS_API_KEY", "test"), args).await;
        assert!(
            stderr.contains(r#"["operator"]"#) && stderr.contains("queue.tasks_pending_depth"),
            "{args:?}: {stderr}"
        );
    }
    std::fs::remove_dir(&report).unwrap();
    let refused = db(&mut inspector(&test), &["verify"], 1).await;
    assert_eq!(refused["failed_stage"], "maintenance");
    assert_eq!(refused["client"], "core");
    assert_eq!(refused["reason"], "unfinished_maintenance");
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
    let stderr = failed_start(&mut inspector(&test), &["serve"]).await;
    assert!(stderr.contains("failed at version 1"), "{stderr}");
    assert!(!stderr.contains("sensitive-row"));
    let entries = before["schema"]["applied"].as_array().unwrap();
    assert_eq!(entries[0]["issue"], "failed");
    assert_eq!(entries[1]["issue"], "checksum");
    assert_ne!(entries[1]["checksum"], entries[1]["expected"]);
    assert_eq!(entries[2]["issue"], "gap");
    assert_eq!(entries.last().unwrap()["issue"], "unknown");
    assert_eq!(
        db(&mut ace(&test), &["migrate"], 1).await["schema"],
        before["schema"]
    );
    assert_eq!(
        db(&mut ace(&test), &["verify"], 1).await["failed_stage"],
        "history"
    );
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
    assert_eq!(failed["category"], "configuration");
    let refused = db(
        ace(&test).env(
            URL_VAR,
            "postgres://sensitive-row:sensitive-row@localhost/test?host=/missing/sensitive-row",
        ),
        &["status"],
        1,
    )
    .await;
    assert_eq!(refused["failed_stage"], "connect");
    assert_eq!(refused["category"], "io");
}

async fn inspection_failures(test: &TestDb, full: &[&str]) {
    let pool = test.db().pool();
    let role = format!("{}_inspect", test.name());
    let restricted = || inspect_as(test, &role);
    db(&mut restricted(), full, 0).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "REVOKE SELECT ON public._sqlx_migrations FROM {role}"
    )))
    .execute(pool)
    .await
    .unwrap();
    for mode in [full, &full[..full.len() - 1]] {
        let denied = db(&mut restricted(), mode, 1).await;
        assert_eq!(denied["failed_stage"], "history");
        assert_eq!(denied["sqlstate"], "42501");
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "
        GRANT SELECT ON public._sqlx_migrations TO {role};
        ALTER TABLE workspace_metrics.linkage RENAME TO unavailable"
    )))
    .execute(pool)
    .await
    .unwrap();
    for mode in [full, &full[..full.len() - 1]] {
        let denied = db(&mut restricted(), mode, 1).await;
        assert_eq!(denied["failed_stage"], "privileges");
        assert_eq!(denied["roles"], serde_json::json!({}));
    }
    sqlx::query("ALTER TABLE workspace_metrics.unavailable RENAME TO linkage")
        .execute(pool)
        .await
        .unwrap();
}

async fn violation(test: &TestDb, mapping: &str, kind: &str, grant: &str) {
    let service = mapping.split_once('=').unwrap().0;
    let args = ["verify", "--role", mapping, "--require-complete"];
    for mode in [&args[..3], &args[..]] {
        let denied = db(&mut inspector(test), mode, 1).await;
        assert_eq!(denied["failed_stage"], "privileges");
        assert_eq!(denied["roles"][service][kind], serde_json::json!([grant]));
    }
}

#[tokio::test]
async fn permissions_include_inheritance_and_strict_coverage() {
    let test = std::sync::Arc::new(TestDb::new().await);
    let pool = test.db().pool();
    let prefix = test.name();
    // AI startup inspects session_user, so it needs a separate login.
    let password: String = sqlx::query_scalar("SELECT gen_random_uuid()::text")
        .fetch_one(pool)
        .await
        .unwrap();
    // All identifiers come from TestDb's fixed prefix and numeric suffixes.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("
        CREATE ROLE {prefix}_web;
        CREATE ROLE {prefix}_scheduler;
        CREATE ROLE {prefix}_ai LOGIN PASSWORD '{password}' IN ROLE ace_rs_ai;
        CREATE ROLE {prefix}_inspect;
        GRANT USAGE ON SCHEMA public TO {prefix}_inspect;
        GRANT SELECT ON public._sqlx_migrations TO {prefix}_inspect;
        CREATE ROLE {prefix}_group;
        GRANT SELECT(version,checksum,success) ON public._sqlx_migrations TO {prefix}_web;
        GRANT SELECT(version,success) ON public._sqlx_migrations TO {prefix}_scheduler;
        GRANT SELECT(checksum) ON public._sqlx_migrations TO {prefix}_group;
        CREATE ROLE {prefix}_reader;
        CREATE ROLE {prefix}_reports;
        GRANT {prefix}_reader TO {prefix}_reports;
        GRANT USAGE ON SCHEMA workspace_metrics TO {prefix}_reader, {prefix}_web, {prefix}_scheduler;
        GRANT SELECT (analyst, review_id, recorded_at, expires_at, alert, alert_type,
            queue_class, workspace, workspace_version, is_default, screen, renderer,
            renderer_version, kind, outcome, bulk_count, has_comment, timing)
            ON workspace_metrics.events TO {prefix}_reader, {prefix}_web;
        GRANT INSERT, SELECT(dedupe) ON workspace_metrics.events TO {prefix}_web;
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

        inspection_failures(&child, &full).await;
        let name = child.name();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "
            GRANT USAGE ON SCHEMA workspace_metrics TO {name}_group;
            GRANT SELECT ON workspace_metrics.linkage TO {name}_group;
            GRANT {name}_group TO {name}_reports WITH INHERIT FALSE, SET TRUE"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
        violation(
            &child,
            &reporting,
            "forbidden",
            "SELECT on workspace_metrics.linkage",
        )
        .await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT {name}_group TO {name}_reports WITH SET FALSE"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
        db(&mut inspector(&child), &full, 0).await;

        let mut incomplete = full.to_vec();
        incomplete.extend(["--client", "scheduler"]);
        let missing = db(&mut inspector(&child), &incomplete, 1).await;
        assert_eq!(missing["failed_stage"], "coverage");
        assert_eq!(missing["client"], "scheduler");
        assert_eq!(missing["reason"], "missing_role");

        let ai = format!("{name}_ai");
        let start = || {
            let mut cmd = command(&child, |url| {
                url.set_username(&ai).unwrap();
                url.set_password(Some(&password)).unwrap();
            });
            cmd.env("ACE_RS_AI_LISTEN", "invalid");
            cmd
        };
        let healthy = failed_start(&mut start(), &["serve-ai"]).await;
        assert!(healthy.contains("binding invalid"), "{healthy}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT MAINTAIN ON analysis.roots TO {ai}"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
        let blocked = failed_start(&mut start(), &["serve-ai"]).await;
        assert!(blocked.contains("MAINTAIN on analysis.roots"), "{blocked}");
        violation(
            &child,
            &format!("ai={ai}"),
            "forbidden",
            "MAINTAIN on analysis.roots",
        )
        .await;
        for service in ["scheduler", "collectors", "hunts", "core"] {
            violation(
                &child,
                &format!("{service}={name}_scheduler"),
                "missing",
                "SELECT on public._sqlx_migrations.checksum",
            )
            .await;
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT {name}_group TO {name}_scheduler;
             GRANT USAGE ON SCHEMA public TO ace_rs_ai, {name}_web;
             REVOKE USAGE ON SCHEMA public FROM PUBLIC"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
        violation(&child, &cleanup, "missing", "USAGE on public").await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT USAGE ON SCHEMA public TO {name}_group"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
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
        ];
        let partial = db(&mut inspector(&child), &mixed, 0).await;
        for service in ["web", "scheduler"] {
            assert_eq!(partial["roles"][service]["coverage"], "partial");
            assert_eq!(
                partial["roles"][service]["checks"],
                serde_json::json!(["workspace_metrics", "migration_history"])
            );
        }
        for service in ["core", "collectors", "hunts"] {
            assert_eq!(partial["roles"][service]["coverage"], "partial");
            assert_eq!(
                partial["roles"][service]["checks"],
                serde_json::json!(["migration_history"])
            );
        }
        for mapping in [web.as_str(), "core=ace_rs_ai"] {
            let strict = ["verify", "--role", mapping, "--require-complete"];
            let denied = db(&mut inspector(&child), &strict, 1).await;
            assert_eq!(denied["failed_stage"], "coverage");
            assert_eq!(denied["client"], mapping.split_once('=').unwrap().0);
            assert_eq!(denied["reason"], "incomplete_policy");
        }
        let empty = db(&mut inspector(&child), &["verify", "--require-complete"], 1).await;
        assert_eq!(empty["failed_stage"], "coverage");
        assert_eq!(empty["reason"], "empty_mapping");

        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "
            REVOKE SELECT(dedupe) ON workspace_metrics.events FROM {name}_web;
            REVOKE UPDATE(expires_at) ON workspace_metrics.linkage FROM {name}_scheduler;
            GRANT SELECT(token) ON workspace_metrics.linkage TO {name}_reader;
            REVOKE USAGE ON SCHEMA ai FROM ace_rs_ai;"
        )))
        .execute(child.db().pool())
        .await
        .unwrap();
        violation(
            &child,
            &web,
            "missing",
            "SELECT on workspace_metrics.events.dedupe",
        )
        .await;
        violation(
            &child,
            &cleanup,
            "missing",
            "UPDATE on workspace_metrics.linkage.expires_at",
        )
        .await;
        violation(
            &child,
            &reporting,
            "forbidden",
            "SELECT on workspace_metrics.linkage",
        )
        .await;
        violation(&child, "ai=ace_rs_ai", "missing", "USAGE on ai").await;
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
            let mut strict = args.to_vec();
            strict.push("--require-complete");
            assert_eq!(
                db(&mut inspector(&child), &strict, 1).await["failed_stage"],
                "mapping"
            );
        }
    })
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "
        DROP OWNED BY {prefix}_inspect,{prefix}_ai,{prefix}_group,{prefix}_web,{prefix}_scheduler,{prefix}_reader,{prefix}_reports;
        DROP ROLE {prefix}_inspect,{prefix}_ai,{prefix}_group,{prefix}_web,{prefix}_scheduler,{prefix}_reader,{prefix}_reports;"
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
    assert_eq!(failed["category"], "timeout");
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

async fn failed_start(cmd: &mut Command, args: &[&str]) -> String {
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.args(args).output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8(out.stderr).unwrap()
}

#[tokio::test]
async fn missing_bucket_leaves_the_pending_upgrade_and_comment_alone() {
    let test = TestDb::empty().await.unwrap();
    let pool = test.db().pool();
    ace_core::db::MIGRATOR.run_to(89, pool).await.unwrap();
    sqlx::query(
        r#"WITH actor AS (
        INSERT INTO service.users(id,username,password_hash,created_by)
        VALUES(gen_random_uuid(),'test','$argon2id$dummy','{"kind":"internal","id":"test"}')
        RETURNING id,created_by)
        INSERT INTO analysis.observable_comments(type,value,author_id,created_by,comment)
        SELECT 'fqdn','a.example',id,created_by,' test ' FROM actor"#,
    )
    .execute(pool)
    .await
    .unwrap();
    for args in [&["serve", "--mode", "core"][..], &["serve"]] {
        let stderr = failed_start(&mut ace(&test), args).await;
        assert!(stderr.contains("ACE_RS_BUCKET_NAME"), "{stderr}");
        let row: (i64, String) = sqlx::query_as(
            "SELECT (SELECT max(version) FROM public._sqlx_migrations), comment
             FROM analysis.observable_comments",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(row, (89, " test ".into()));
    }
}

#[tokio::test]
async fn retry_repairs_interrupted_queue_indexes_and_preserves_valid_ones() {
    let test = TestDb::empty().await.unwrap();
    let pool = test.db().pool();
    ace_core::db::MIGRATOR.run_to(102, pool).await.unwrap();
    // The concurrent builder creates the index before waiting for existing writers.
    let mut writer = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE queue.tasks IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .unwrap();
    let failed = db(&mut ace(&test), &["migrate"], 1).await;
    writer.rollback().await.unwrap();
    assert_eq!(failed["sqlstate"], "55P03");
    let validity =
        "SELECT indisvalid FROM pg_index WHERE indexrelid='queue.tasks_sqs_unsent'::regclass";
    assert!(
        !sqlx::query_scalar::<_, bool>(validity)
            .fetch_one(pool)
            .await
            .unwrap()
    );
    let interrupted = db(&mut ace(&test), &["status"], 0).await;
    assert_eq!(
        interrupted["schema"]["maintenance"],
        serde_json::json!(["queue.tasks_sqs_unsent"])
    );
    let retried = db(&mut ace(&test), &["migrate"], 0).await;
    assert_eq!(retried["schema"]["state"], "ready");
    assert!(
        sqlx::query_scalar::<_, bool>(validity)
            .fetch_one(pool)
            .await
            .unwrap()
    );

    let oid = "SELECT 'queue.tasks_sqs_unsent'::regclass::oid::bigint";
    let before: i64 = sqlx::query_scalar(oid).fetch_one(pool).await.unwrap();
    sqlx::raw_sql(
        "DROP INDEX queue.actions_sqs_unsent, queue.commands_sqs_unsent, queue.scans_sqs_unsent;
                   CREATE INDEX scans_sqs_unsent ON queue.tasks (id)",
    )
    .execute(pool)
    .await
    .unwrap();
    let incomplete = db(&mut inspector(&test), &["verify"], 1).await;
    assert_eq!(
        incomplete["schema"]["maintenance"],
        serde_json::json!([
            "queue.actions_sqs_unsent",
            "queue.commands_sqs_unsent",
            "queue.scans_sqs_unsent"
        ])
    );
    // A same-named index on another table belongs to someone else.
    let collision = db(&mut ace(&test), &["migrate"], 1).await;
    assert_eq!(collision["failed_stage"], "queue_indexes");
    sqlx::query("DROP INDEX queue.scans_sqs_unsent")
        .execute(pool)
        .await
        .unwrap();
    db(&mut ace(&test), &["migrate"], 0).await;
    assert_eq!(
        db(&mut inspector(&test), &["verify"], 0).await["schema"]["state"],
        "ready"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(oid)
            .fetch_one(pool)
            .await
            .unwrap(),
        before
    );
}

async fn start_until_archive_settings(test: &TestDb, args: &[&str]) -> String {
    // Bind ephemeral ports, then stop at the first setting after automatic
    // migration. No workers or schedulers start on this database.
    let cache = std::env::temp_dir().join(test.name());
    let stderr = failed_start(
        ace(test)
            .env("ACE_RS_BUCKET_NAME", "test")
            .env("ACE_RS_BUCKET_ENDPOINT", "http://127.0.0.1:0")
            .env("ACE_RS_BUCKET_REGION", "us-east-1")
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .env("ACE_RS_CACHE_DIR", &cache)
            .env("ACE_RS_API_LISTEN", "127.0.0.1:0")
            .env("ACE_RS_WEB_LISTEN", "127.0.0.1:0")
            .env("ACE_RS_LOG", "ace_core::db::schema=info")
            .env("ACE_RS_LOG_FORMAT", "json")
            .env("ACE_RS_ENCRYPTION_KEY", "invalid"),
        args,
    )
    .await;
    if cache.exists() {
        std::fs::remove_dir_all(cache).unwrap();
    }
    assert!(stderr.contains("email archive"), "{stderr}");
    stderr
}

#[tokio::test]
async fn startup_logs_a_committed_upgrade_once() {
    let test = TestDb::empty().await.unwrap();
    ace_core::db::MIGRATOR
        .run_to(89, test.db().pool())
        .await
        .unwrap();
    let args = ["serve", "--mode", "core"];
    let first = start_until_archive_settings(&test, &args).await;
    let event = first
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|row| row["fields"]["message"] == "applied database migrations")
        .unwrap_or_else(|| panic!("{first}"));
    assert_eq!(event["level"], "INFO");
    assert_eq!(event["fields"]["previous"], 89);
    assert_eq!(event["fields"]["target"], latest_migration());
    let restart = start_until_archive_settings(&test, &args).await;
    assert!(
        !restart.contains("applied database migrations"),
        "{restart}"
    );
}

#[tokio::test]
async fn only_core_and_combined_startup_repair_by_default() {
    let test = TestDb::new().await;
    let pool = test.db().pool();
    for args in [&["serve", "--mode", "core"][..], &["serve"]] {
        sqlx::query("DROP INDEX queue.tasks_pending_depth")
            .execute(pool)
            .await
            .unwrap();
        for service in [&["serve", "--mode", "web"][..], &["serve-ai"]] {
            let refused = failed_start(&mut ace(&test), service).await;
            assert!(refused.contains("queue.tasks_pending_depth"), "{refused}");
        }
        start_until_archive_settings(&test, args).await;
        let ready = db(&mut inspector(&test), &["verify"], 0).await;
        let oid = "SELECT 'queue.tasks_pending_depth'::regclass::oid::bigint";
        let before: i64 = sqlx::query_scalar(oid).fetch_one(pool).await.unwrap();
        let restarted = failed_start(&mut inspector(&test), args).await;
        assert!(restarted.contains("ACE_RS_BUCKET_NAME"), "{restarted}");
        assert_eq!(db(&mut inspector(&test), &["verify"], 0).await, ready);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(oid)
                .fetch_one(pool)
                .await
                .unwrap(),
            before
        );
    }
}

#[tokio::test]
async fn populated_databases_require_intact_history() {
    for damage in [
        "DROP TABLE public._sqlx_migrations",
        "TRUNCATE public._sqlx_migrations",
        "UPDATE public._sqlx_migrations SET checksum='bad' WHERE version=2",
    ] {
        let test = TestDb::new().await;
        let pool = test.db().pool();
        sqlx::query(damage).execute(pool).await.unwrap();
        let history = || async {
            let exists: bool =
                sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
                    .fetch_one(pool)
                    .await
                    .unwrap();
            if exists {
                Some(sqlx::query_scalar::<_,String>(
                    "SELECT row_to_json(m)::text FROM public._sqlx_migrations m ORDER BY version")
                    .fetch_all(pool).await.unwrap())
            } else {
                None
            }
        };
        let before = history().await;
        for action in ["status", "verify", "migrate"] {
            let report = db(&mut ace(&test), &[action], 1).await;
            assert_eq!(report["failed_stage"], "history", "{damage}: {action}");
            assert_eq!(report["schema"]["state"], "invalid");
            assert_eq!(history().await, before, "{damage}: {action}");
        }
    }
}

#[tokio::test]
async fn offline_compatibility_matches_live_reports() {
    let mut offline = Command::new(env!("CARGO_BIN_EXE_ace"));
    offline
        .env_clear()
        .kill_on_drop(true)
        .env("ACE_RS_DATABASE_URL_SECRET", "file:/missing");
    let contract = db(&mut offline, &["compatibility"], 0).await;
    let target = latest_migration();
    assert_eq!(contract["version"], 1);
    assert_eq!(contract["target"], target);
    for client in [
        "core",
        "web",
        "ai",
        "scheduler",
        "collectors",
        "hunts",
        "exports",
        "reporting",
        "operator",
    ] {
        assert_eq!(
            contract["clients"][client],
            serde_json::json!([target]),
            "{client}"
        );
    }
    let test = TestDb::new().await;
    let unknown = db(
        &mut inspector(&test),
        &["verify", "--client", "web", "--client", "sensitive-row"],
        1,
    )
    .await;
    assert_eq!(unknown["failed_stage"], "compatibility");
    assert_eq!(unknown["client_position"], 2);
    assert_eq!(unknown["reason"], "unknown_client");
    for args in [&["status"][..], &["verify", "--client", "web"]] {
        let report = db(&mut inspector(&test), args, 0).await;
        assert_eq!(report["schema"]["compatibility"], contract);
        for row in report["schema"]["applied"].as_array().unwrap() {
            assert_eq!(
                contract["checksums"][row["version"].to_string()],
                row["checksum"]
            );
        }
    }
}

#[tokio::test]
async fn an_unapproved_removal_blocks_restart_verification_and_migration() {
    let test = TestDb::new().await;
    let pool = test.db().pool();
    let version = latest_migration() + 1;
    let removal = "ALTER TABLE workspace_metrics.events DROP COLUMN timing";
    sqlx::query(removal).execute(pool).await.unwrap();
    sqlx::query(
        "INSERT INTO public._sqlx_migrations
            (version, description, success, checksum, execution_time)
         VALUES ($1, 'remove timing', true, sha384(convert_to($2, 'UTF8')), 0)",
    )
    .bind(version)
    .bind(removal)
    .execute(pool)
    .await
    .unwrap();
    for args in [
        &["status"][..],
        &["verify", "--client", "web"],
        &["migrate"],
    ] {
        let report = db(&mut ace(&test), args, 1).await;
        assert_eq!(report["failed_stage"], "history");
        let last = report["schema"]["applied"]
            .as_array()
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(last["version"], version);
        assert_eq!(last["issue"], "unknown");
    }
    let stderr = failed_start(&mut inspector(&test), &["serve", "--mode", "web"]).await;
    assert!(
        stderr.contains(&format!("unknown at version {version}")),
        "{stderr}"
    );
}
