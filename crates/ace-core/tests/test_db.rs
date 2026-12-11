//! PLAN.md 2.3: each test gets its own copy of a template database built once, and tests run in
//! parallel on separate databases.

use std::collections::BTreeSet;

use ace_core::db::{AREAS, DbConfig};
use ace_core::testing::{TestDb, template_name};
use sqlx::{Connection, PgConnection};

/// The databases on the server whose names start with `prefix`.
async fn databases(prefix: &str) -> BTreeSet<String> {
    let options = DbConfig::from_env("ace-core-test")
        .expect("ACE_RS_DATABASE_URL")
        .database("postgres")
        .connect_options();
    let mut admin = PgConnection::connect_with(&options)
        .await
        .expect("connects");
    let names: Vec<String> =
        sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE starts_with(datname, $1)")
            .bind(prefix)
            .fetch_all(&mut admin)
            .await
            .expect("lists databases");
    names.into_iter().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tests_run_in_parallel_on_separate_databases() {
    // eight tests' databases, made at the same time and all open at once
    let mut made = tokio::task::JoinSet::new();
    for _ in 0..8 {
        made.spawn(TestDb::new());
    }
    let test_dbs: Vec<TestDb> = made.join_all().await;

    let names: BTreeSet<&str> = test_dbs.iter().map(TestDb::name).collect();
    assert_eq!(names.len(), 8, "{names:?}");
    for test_db in &test_dbs {
        let db = test_db.db();
        let current: String = sqlx::query_scalar("SELECT current_database()::text")
            .fetch_one(db.pool())
            .await
            .expect("reads");
        assert_eq!(current, test_db.name());
        // each is a migrated copy of the template
        assert_eq!(db.areas().await.expect("lists the areas"), AREAS);
        // and what one test writes, the others don't see
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE TABLE analysis.mark (name text); INSERT INTO analysis.mark VALUES ('{}')",
            test_db.name()
        )))
        .execute(db.pool())
        .await
        .expect("writes");
    }
    for test_db in &test_dbs {
        let marks: Vec<String> = sqlx::query_scalar("SELECT name FROM analysis.mark")
            .fetch_all(test_db.db().pool())
            .await
            .expect("reads");
        assert_eq!(marks, [test_db.name()]);
    }

    // the current migrations and seed template exists (concurrent worktrees may keep their own
    // active templates until STALE_AFTER)
    let templates = databases("ace_rs_template_").await;
    assert!(
        templates.contains(&template_name()),
        "expected {} in {templates:?}",
        template_name()
    );

    // dropping a test's database handle drops the database
    let gone: Vec<String> = test_dbs.iter().map(|t| t.name().to_owned()).collect();
    drop(test_dbs);
    let left = databases("ace_rs_test_").await;
    for name in gone {
        assert!(!left.contains(&name), "{name} is still there");
    }
}

async fn drop_test_template(admin: &mut PgConnection, name: &str) {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(&mut *admin)
            .await
            .expect("checks template existence");
    if exists {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            r#"ALTER DATABASE "{name}" WITH IS_TEMPLATE false"#
        )))
        .execute(&mut *admin)
        .await
        .expect("unmarks test template");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#
        )))
        .execute(&mut *admin)
        .await
        .expect("drops test template");
    }
}

#[tokio::test]
async fn fresh_sibling_template_survives_while_stale_template_is_swept() {
    let options = DbConfig::from_env("ace-core-test")
        .expect("ACE_RS_DATABASE_URL")
        .database("postgres")
        .connect_options();
    let mut admin = PgConnection::connect_with(&options)
        .await
        .expect("connects");

    let pid = std::process::id();
    let fresh = format!("ace_rs_template_f{pid:015x}");
    let stale = format!("ace_rs_template_0{pid:015x}");
    drop_test_template(&mut admin, &fresh).await;
    drop_test_template(&mut admin, &stale).await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let old = now.saturating_sub(7200);

    for (name, used_at) in [(&fresh, now), (&stale, old)] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(r#"CREATE DATABASE "{name}""#)))
            .execute(&mut admin)
            .await
            .expect("creates fake sibling template");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            r#"ALTER DATABASE "{name}" WITH IS_TEMPLATE true ALLOW_CONNECTIONS false"#
        )))
        .execute(&mut admin)
        .await
        .expect("marks fake sibling template");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            r#"COMMENT ON DATABASE "{name}" IS 'used_at={used_at}'"#
        )))
        .execute(&mut admin)
        .await
        .expect("stamps fake sibling template");
    }

    // Trigger TestDb::new() in this process so build_template runs its sweep.
    let test_db = TestDb::new().await;
    let templates = databases("ace_rs_template_").await;
    let current = template_name();
    let current_comment: Option<String> = sqlx::query_scalar(
        "SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = $1",
    )
    .bind(&current)
    .fetch_one(&mut admin)
    .await
    .expect("reads current template comment");

    drop(test_db);
    drop_test_template(&mut admin, &fresh).await;
    drop_test_template(&mut admin, &stale).await;

    assert!(
        templates.contains(&fresh),
        "fresh sibling template {fresh} was dropped by build_template; templates={templates:?}"
    );
    assert!(
        !templates.contains(&stale),
        "stale template {stale} was not swept; templates={templates:?}"
    );
    assert!(
        current_comment
            .as_deref()
            .and_then(|c| c.strip_prefix("used_at="))
            .and_then(|s| s.parse::<u64>().ok())
            .is_some(),
        "current template {current} missing used_at comment: {current_comment:?}"
    );
}
