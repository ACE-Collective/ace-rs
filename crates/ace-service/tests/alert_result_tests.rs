use crate::common::*;
use ace_service::ResultAddition;

#[tokio::test]
async fn reads_one_result_with_visible_additions_without_auditing_or_unrelated_details() {
    let test_db = TestDb::new().await;
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let service = service(&single_db);
    let reader = holding(&service, &single_db, "reader", &[("alert", "read")]).await;
    let pool = single_db.pool();

    let root = ace_core::tree::NewRoot {
        description: "Scoped result alert".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(pool)
        .await
        .expect("marks alerted");

    // Selected file observable with multiple paths and display overrides.
    let file_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, display_value)
         VALUES ($1, 'file', repeat('b', 64), 'Attachment', 'invoice')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("file obs");
    sqlx::query(
        "INSERT INTO analysis.files (root_id, observable_id, path, analyzed, depth)
         VALUES ($1, $2, 'later.pdf', false, 0),
                ($1, $2, 'analyzed.pdf', true, 1)",
    )
    .bind(root.id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("file paths");

    let chosen_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, error, tags, details, cached_at)
         VALUES ($1, $2, 'pdf_analyzer', 'pdf_analysis', 1, 'PDF summary', 'partial warning', ARRAY['macro'], '{\"pages\": 2}'::jsonb, now() - interval '5 minutes')
         RETURNING id",
    )
    .bind(root.id)
    .bind(file_obs)
    .fetch_one(pool)
    .await
    .expect("chosen result");

    // Child additions: repeated file observable, IP in between, ignored edge, ignored observable.
    let child_file: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, tags)
         VALUES ($1, 'file', repeat('c', 64), ARRAY['extracted'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("child file");
    sqlx::query(
        "INSERT INTO analysis.files (root_id, observable_id, path, analyzed, depth)
         VALUES ($1, $2, 'b_alias.txt', false, 1),
                ($1, $2, 'a_primary.txt', true, 2)",
    )
    .bind(root.id)
    .bind(child_file)
    .execute(pool)
    .await
    .expect("child file paths");

    let child_ip: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, tags)
         VALUES ($1, 'ip', '198.51.100.4', 'Source IP', ARRAY['c2'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("child ip");

    let ignored_edge: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'ignored-edge.example')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ignored edge");

    let ignored_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, ignored)
         VALUES ($1, 'fqdn', 'ignored-obs.example', true)
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(pool)
    .await
    .expect("ignored obs");

    sqlx::query(
        "INSERT INTO analysis.result_additions (root_id, result_id, observable_id, path, ignored)
         VALUES ($1, $2, $3, 'p1', false),
                ($1, $2, $4, NULL, false),
                ($1, $2, $3, 'p2', false),
                ($1, $2, $5, NULL, true),
                ($1, $2, $6, NULL, false)",
    )
    .bind(root.id)
    .bind(chosen_id)
    .bind(child_file)
    .bind(child_ip)
    .bind(ignored_edge)
    .bind(ignored_obs)
    .execute(pool)
    .await
    .expect("additions");

    // 50 unrelated results with TOASTed incompressible JSON details.
    let mut varied = String::with_capacity(8192);
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for _ in 0..512 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        use std::fmt::Write as _;
        write!(varied, "{state:016x}").expect("writes hex");
    }
    let huge = serde_json::json!({ "blob": varied });
    sqlx::query(
        "WITH obs AS (
             INSERT INTO analysis.observables (root_id, type, value)
             SELECT $1, 'fqdn', 'other-' || i || '.example'
             FROM generate_series(1, 50) AS i
             RETURNING id
         )
         INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         SELECT $1, obs.id, 'heavy', 'heavy_type', 1, 'Heavy', $2
         FROM obs",
    )
    .bind(root.id)
    .bind(&huge)
    .execute(pool)
    .await
    .expect("unrelated results");

    sqlx::query(
        "ANALYZE analysis.results, analysis.observables, analysis.result_additions, analysis.files",
    )
    .execute(pool)
    .await
    .expect("analyzes");
    sqlx::query("SET enable_seqscan = off")
        .execute(pool)
        .await
        .expect("disables seqscan");

    let audits_before: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(pool)
        .await
        .expect("counts audits");

    let read_stats = || {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears");
            let tuples: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads tuples");
            let toast: i64 = sqlx::query_scalar(
                "SELECT COALESCE(toast_blks_read, 0) + COALESCE(toast_blks_hit, 0)
                 FROM pg_statio_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads toast");
            (tuples, toast)
        }
    };

    let (t0, b0) = read_stats().await;
    let found = service
        .alert_result(&reader, root.id, chosen_id)
        .await
        .expect("reads result");
    let (t1, b1) = read_stats().await;

    assert_eq!(t1 - t0, 1, "only the chosen result row is fetched");
    assert_eq!(b1 - b0, 0, "unrelated TOASTed details are not touched");
    assert_eq!(found.alert_id, root.id);
    assert_eq!(found.alert_title, "Scoped result alert");
    assert_eq!(found.observable_id, file_obs);
    assert_eq!(found.observable_label, "Attachment (file)");
    assert_eq!(found.observable_value, "invoice (analyzed.pdf)");
    assert_eq!(found.result.id, chosen_id);
    assert_eq!(found.result.module, "pdf_analyzer");
    assert_eq!(found.result.analysis_type, "pdf_analysis");
    assert_eq!(found.result.schema_version, 1);
    assert_eq!(found.result.summary.as_deref(), Some("PDF summary"));
    assert_eq!(found.result.error.as_deref(), Some("partial warning"));
    assert_eq!(found.result.tags, vec!["macro"]);
    assert_eq!(found.result.details, serde_json::json!({ "pages": 2 }));
    assert!(found.result.cached_at.is_some());
    assert!(!found.more_added);
    assert_eq!(
        found.added,
        vec![
            ResultAddition {
                id: child_file,
                label: "file".to_owned(),
                value: "a_primary.txt".to_owned(),
                tags: vec!["extracted".to_owned()],
            },
            ResultAddition {
                id: child_ip,
                label: "Source IP (ip)".to_owned(),
                value: "198.51.100.4".to_owned(),
                tags: vec!["c2".to_owned()],
            },
        ]
    );

    let audits_after: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(pool)
        .await
        .expect("counts audits");
    assert_eq!(audits_after, audits_before);
}

#[tokio::test]
async fn alert_result_caps_visible_additions_and_reports_more() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let root_id = an_alert(db).await;

    let obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'root.example')
         RETURNING id",
    )
    .bind(root_id)
    .fetch_one(db.pool())
    .await
    .expect("obs");
    let result_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, details)
         VALUES ($1, $2, 'dns', 'fqdn_analysis', 1, '{}'::jsonb)
         RETURNING id",
    )
    .bind(root_id)
    .bind(obs)
    .fetch_one(db.pool())
    .await
    .expect("result");

    // 503 children: #1 is an ignored observable, #2 has an ignored edge, leaving 501 visible.
    sqlx::query(
        "WITH children AS (
             INSERT INTO analysis.observables (root_id, type, value, ignored)
             SELECT $1, 'fqdn', 'child-' || i || '.example', i = 1
             FROM generate_series(1, 503) AS i ORDER BY i RETURNING id, value
         )
         INSERT INTO analysis.result_additions (root_id, result_id, observable_id, ignored)
         SELECT $1, $2, id, value = 'child-2.example' FROM children ORDER BY id",
    )
    .bind(root_id)
    .bind(result_id)
    .execute(db.pool())
    .await
    .expect("children");

    let found = service
        .alert_result(&reader, root_id, result_id)
        .await
        .expect("reads result");
    assert_eq!(
        found.added.len(),
        ace_service::MAX_OBSERVABLES_PAGE as usize
    );
    assert!(found.more_added);
    assert_eq!(found.added[0].value, "child-3.example");
    assert_eq!(found.added.last().expect("last").value, "child-502.example");
}

#[tokio::test]
async fn alert_result_rejects_mismatched_alerts_non_alert_roots_and_unpermitted_actors() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let nobody = holding(&service, db, "nobody", &[]).await;

    let alert_a = an_alert(db).await;
    let alert_b = an_alert(db).await;
    let unalerted = alert(db).await;

    let insert_result = |root_id: Uuid, value: &'static str| async move {
        let obs: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value)
             VALUES ($1, 'fqdn', $2)
             RETURNING id",
        )
        .bind(root_id)
        .bind(value)
        .fetch_one(db.pool())
        .await
        .expect("obs");
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO analysis.results
                 (root_id, observable_id, module, analysis_type, schema_version, details)
             VALUES ($1, $2, 'dns', 'fqdn_analysis', 1, '{}'::jsonb)
             RETURNING id",
        )
        .bind(root_id)
        .bind(obs)
        .fetch_one(db.pool())
        .await
        .expect("result")
    };
    let res_a = insert_result(alert_a, "a.example").await;
    let res_b = insert_result(alert_b, "b.example").await;
    let res_unalerted = insert_result(unalerted, "unalerted.example").await;

    for (label, root_id, result_id) in [
        ("non-alert root", unalerted, res_unalerted),
        ("missing alert", Uuid::new_v4(), res_a),
        ("missing result", alert_a, 999_999),
        ("result from another alert", alert_a, res_b),
    ] {
        let result = service.alert_result(&reader, root_id, result_id).await;
        assert!(
            matches!(result, Err(ServiceError::NotFound(_))),
            "{label}: expected NotFound, got {result:?}"
        );
    }

    for (label, root_id, result_id) in [
        ("real alert", alert_a, res_a),
        ("non-alert root", unalerted, res_unalerted),
        ("missing alert", Uuid::new_v4(), 999_999),
    ] {
        let result = service.alert_result(&nobody, root_id, result_id).await;
        assert!(
            matches!(
                result,
                Err(ServiceError::PermissionDenied { ref permission, .. })
                    if permission.to_string() == "alert:read"
            ),
            "{label}: expected PermissionDenied(alert:read), got {result:?}"
        );
    }
}

#[tokio::test]
async fn alert_result_tree_matches_alert_tree_without_unrelated_details_or_extra_reads() {
    let test_db = TestDb::new().await;
    let single_db = ace_core::Db::connect(&test_db.config().clone().max_connections(1))
        .await
        .expect("single-connection db");
    let service = service(&single_db);
    let reader = holding(&service, &single_db, "reader", &[("alert", "read")]).await;
    let pool = single_db.pool();

    let root = ace_core::tree::NewRoot {
        description: "Triage result tree alert".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let mut tx = single_db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    let file_hash = "b".repeat(64);
    ace_core::type_step::store_facts(
        &mut tx,
        &file_hash,
        &ace_results::types::file_type::TypeFacts {
            description: "PDF document, version 1.7".to_owned(),
            mime: "application/pdf".to_owned(),
            has_pdf_marker: true,
            ..Default::default()
        },
    )
    .await
    .expect("stores file type");
    tx.commit().await.expect("commits");
    sqlx::query(
        "UPDATE analysis.roots
         SET alerted_at = now(),
             origin = '{\"alert_type\": \"mailbox\", \"details\": {\"subject\": \"hi\"}}'::jsonb
         WHERE id = $1",
    )
    .bind(root.id)
    .execute(pool)
    .await
    .expect("marks alerted");

    let root_created_at: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT created_at FROM analysis.roots WHERE id = $1")
            .bind(root.id)
            .fetch_one(pool)
            .await
            .expect("root created_at");

    // Submission-time file observable (matches root_created_at) with multiple paths, role, and
    // file_type in store.file_types.
    let file_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables
             (root_id, type, value, time, tags, display_type, display_value, created_at)
         VALUES ($1, 'file', $2, now(), ARRAY['attachment'], 'Attachment', 'invoice', $3)
         RETURNING id",
    )
    .bind(root.id)
    .bind(&file_hash)
    .bind(root_created_at)
    .fetch_one(pool)
    .await
    .expect("file obs");
    sqlx::query(
        "INSERT INTO analysis.files (root_id, observable_id, path, role, analyzed, depth)
         VALUES ($1, $2, 'later.pdf', 'copy', false, 0),
                ($1, $2, 'analyzed.pdf', 'email_attachment', true, 1)",
    )
    .bind(root.id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("file paths");

    // Manually added observable (added_by IS NOT NULL -> also a top observable).
    let added_by_actor = serde_json::json!({"kind": "user", "id": "u-1", "name": "Alice"});
    let manual_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables
             (root_id, type, value, tags, added_by, created_at)
         VALUES ($1, 'ip', '198.51.100.4', ARRAY['manual'], $2, $3 + interval '5 seconds')
         RETURNING id",
    )
    .bind(root.id)
    .bind(&added_by_actor)
    .bind(root_created_at)
    .fetch_one(pool)
    .await
    .expect("manual obs");

    let pivot_links = serde_json::json!([
        {"url": "https://pivot.example/pdf", "text": "Inspect PDF"}
    ]);
    let chosen_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, error, tags,
              details, cached_at, pivot_links)
         VALUES ($1, $2, 'pdf_analyzer', 'pdf_analysis', 1, 'PDF summary', 'partial warning',
                 ARRAY['macro'], '{\"pages\": 2}'::jsonb, now() - interval '5 minutes', $3)
         RETURNING id",
    )
    .bind(root.id)
    .bind(file_obs)
    .bind(&pivot_links)
    .fetch_one(pool)
    .await
    .expect("chosen result");

    // Failed task on file_obs without a result -> must appear in `failed`.
    sqlx::query(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, attempts, error)
         VALUES ($1, $2, 'yara_scanner', 'failed', 1, 'timeout reading bytes')",
    )
    .bind(root.id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("failed task");

    // Observable detection linked to chosen_id AND a root detection (ignored by alert_result_tree).
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, result_id, description)
         VALUES ($1, $2, $3, 'suspicious pdf macro'),
                ($1, NULL, NULL, 'root-level tag rule')",
    )
    .bind(root.id)
    .bind(file_obs)
    .bind(chosen_id)
    .execute(pool)
    .await
    .expect("detections");

    // Child addition (visible), ignored edge, relationship, and alert comment.
    let child_obs: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, created_at)
         VALUES ($1, 'fqdn', 'child.example', $2 + interval '10 seconds')
         RETURNING id",
    )
    .bind(root.id)
    .bind(root_created_at)
    .fetch_one(pool)
    .await
    .expect("child obs");
    sqlx::query(
        "INSERT INTO analysis.result_additions (root_id, result_id, observable_id, ignored)
         VALUES ($1, $2, $3, false), ($1, $2, $4, true)",
    )
    .bind(root.id)
    .bind(chosen_id)
    .bind(child_obs)
    .bind(manual_obs)
    .execute(pool)
    .await
    .expect("additions");
    sqlx::query(
        "INSERT INTO analysis.relationships (root_id, observable_id, kind, target_type, target_value)
         VALUES ($1, $2, 'extracted_from', 'fqdn', 'child.example')",
    )
    .bind(root.id)
    .bind(file_obs)
    .execute(pool)
    .await
    .expect("relationship");
    sqlx::query(
        "INSERT INTO analysis.alert_comments (root_id, author_id, created_by, comment)
         VALUES ($1, NULL, '{\"kind\": \"internal\", \"id\": \"scheduler\"}'::jsonb, 'auto note')",
    )
    .bind(root.id)
    .execute(pool)
    .await
    .expect("comment");

    // Sibling + 50 unrelated results with TOASTed incompressible JSON details.
    let mut varied = String::with_capacity(8192);
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for _ in 0..512 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        use std::fmt::Write as _;
        write!(varied, "{state:016x}").expect("writes hex");
    }
    let huge = serde_json::json!({ "blob": varied });
    sqlx::query(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         VALUES ($1, $2, 'sibling_heavy', 'heavy_type', 1, 'Sibling heavy', $3)",
    )
    .bind(root.id)
    .bind(file_obs)
    .bind(&huge)
    .execute(pool)
    .await
    .expect("sibling heavy");
    sqlx::query(
        "WITH obs AS (
             INSERT INTO analysis.observables (root_id, type, value, created_at)
             SELECT $1, 'fqdn', 'other-' || i || '.example', $2 + interval '20 seconds'
             FROM generate_series(1, 50) AS i
             RETURNING id
         )
         INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, summary, details)
         SELECT $1, obs.id, 'heavy', 'heavy_type', 1, 'Heavy', $3
         FROM obs",
    )
    .bind(root.id)
    .bind(root_created_at)
    .bind(&huge)
    .execute(pool)
    .await
    .expect("unrelated results");

    sqlx::query(
        "ANALYZE analysis.results, analysis.observables, analysis.result_additions,
                 analysis.files, analysis.relationships, analysis.alert_comments",
    )
    .execute(pool)
    .await
    .expect("analyzes");

    let audits_before: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(pool)
        .await
        .expect("counts audits");

    let read_stats = || {
        let pool = pool.clone();
        async move {
            let mut conn = pool.acquire().await.expect("acquires");
            sqlx::query("SELECT pg_stat_force_next_flush()")
                .execute(&mut *conn)
                .await
                .expect("flushes");
            sqlx::query("SELECT pg_stat_clear_snapshot()")
                .execute(&mut *conn)
                .await
                .expect("clears");
            let toast: i64 = sqlx::query_scalar(
                "SELECT COALESCE(toast_blks_read, 0) + COALESCE(toast_blks_hit, 0)
                 FROM pg_statio_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'results'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads toast");
            let rel_scans: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'relationships'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads rel scans");
            let comment_scans: i64 = sqlx::query_scalar(
                "SELECT COALESCE(seq_scan, 0) + COALESCE(idx_scan, 0)
                 FROM pg_stat_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'alert_comments'",
            )
            .fetch_one(&mut *conn)
            .await
            .expect("reads comment scans");
            (toast, rel_scans, comment_scans)
        }
    };

    let (b0, r0, c0) = read_stats().await;
    let scoped = service
        .alert_result_tree(&reader, root.id, chosen_id)
        .await
        .expect("reads result tree");
    let (b1, r1, c1) = read_stats().await;
    assert_eq!(b1 - b0, 0, "unrelated TOASTed details are not touched");
    assert_eq!(r1 - r0, 0, "relationships table is not queried");
    assert_eq!(c1 - c0, 0, "alert_comments table is not queried");

    // Full alert_tree read confirms the stats above detect TOAST, relationships, and comments.
    let (b2, r2, c2) = read_stats().await;
    let full = service
        .alert_tree(&reader, root.id)
        .await
        .expect("reads full tree");
    let (b3, r3, c3) = read_stats().await;
    assert!(b3 - b2 > 0, "full alert_tree touches unrelated TOAST");
    assert!(r3 - r2 > 0, "full alert_tree scans relationships");
    assert!(c3 - c2 > 0, "full alert_tree scans alert_comments");

    assert_eq!(scoped.alert_id, full.alert.summary.id);
    assert_eq!(scoped.alert_title, full.alert.summary.title);
    assert_eq!(scoped.top, full.top);
    assert_eq!(scoped.top, vec![file_obs, manual_obs]);
    assert_eq!(scoped.additions, full.additions);
    assert_eq!(scoped.truncated, full.truncated);

    // Every observable matches alert_tree except relationships (empty) and non-selected details ({}).
    let mut expected_observables = full.observables;
    for observable in &mut expected_observables {
        observable.relationships.clear();
        for res in &mut observable.results {
            if res.id != chosen_id {
                res.details = serde_json::json!({});
            }
        }
    }
    assert_eq!(scoped.observables, expected_observables);

    let audits_after: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(pool)
        .await
        .expect("counts audits");
    assert_eq!(audits_after, audits_before);
}

#[tokio::test]
async fn alert_result_tree_rejects_mismatched_non_alert_unpermitted_and_truncated() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let nobody = holding(&service, db, "nobody", &[]).await;

    let alert_a = an_alert(db).await;
    let alert_b = an_alert(db).await;
    let unalerted = alert(db).await;

    let insert_result = |root_id: Uuid, value: &'static str| async move {
        let obs: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.observables (root_id, type, value)
             VALUES ($1, 'fqdn', $2)
             RETURNING id",
        )
        .bind(root_id)
        .bind(value)
        .fetch_one(db.pool())
        .await
        .expect("obs");
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO analysis.results
                 (root_id, observable_id, module, analysis_type, schema_version, details)
             VALUES ($1, $2, 'dns', 'fqdn_analysis', 1, '{}'::jsonb)
             RETURNING id",
        )
        .bind(root_id)
        .bind(obs)
        .fetch_one(db.pool())
        .await
        .expect("result")
    };
    let res_a = insert_result(alert_a, "a.example").await;
    let res_b = insert_result(alert_b, "b.example").await;
    let res_unalerted = insert_result(unalerted, "unalerted.example").await;

    for (label, root_id, result_id) in [
        ("non-alert root", unalerted, res_unalerted),
        ("missing alert", Uuid::new_v4(), res_a),
        ("missing result", alert_a, 999_999),
        ("result from another alert", alert_a, res_b),
    ] {
        let result = service.alert_result_tree(&reader, root_id, result_id).await;
        assert!(
            matches!(result, Err(ServiceError::NotFound(_))),
            "{label}: expected NotFound, got {result:?}"
        );
    }

    for (label, root_id, result_id) in [
        ("real alert", alert_a, res_a),
        ("non-alert root", unalerted, res_unalerted),
        ("missing alert", Uuid::new_v4(), 999_999),
    ] {
        let result = service.alert_result_tree(&nobody, root_id, result_id).await;
        assert!(
            matches!(
                result,
                Err(ServiceError::PermissionDenied { ref permission, .. })
                    if permission.to_string() == "alert:read"
            ),
            "{label}: expected PermissionDenied(alert:read), got {result:?}"
        );
    }

    // A result on an observable past MAX_TREE_OBSERVABLES returns NotFound (matching alert_tree +
    // ResultPage::new), while an in-window result reports truncated = true.
    let big_alert = an_alert(db).await;
    let obs_ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'o-' || i || '.example'
         FROM generate_series(1, $2) AS i
         ORDER BY i
         RETURNING id",
    )
    .bind(big_alert)
    .bind(ace_service::MAX_TREE_OBSERVABLES + 1)
    .fetch_all(db.pool())
    .await
    .expect("inserts 5001 observables");
    let first_obs = obs_ids[0];
    let overflow_obs = *obs_ids.last().expect("last obs");
    let in_window_res: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, details)
         VALUES ($1, $2, 'dns', 'fqdn_analysis', 1, '{\"ok\": true}'::jsonb)
         RETURNING id",
    )
    .bind(big_alert)
    .bind(first_obs)
    .fetch_one(db.pool())
    .await
    .expect("in-window result");
    let overflow_res: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results
             (root_id, observable_id, module, analysis_type, schema_version, details)
         VALUES ($1, $2, 'dns', 'fqdn_analysis', 1, '{\"ok\": false}'::jsonb)
         RETURNING id",
    )
    .bind(big_alert)
    .bind(overflow_obs)
    .fetch_one(db.pool())
    .await
    .expect("overflow result");

    let in_window = service
        .alert_result_tree(&reader, big_alert, in_window_res)
        .await
        .expect("in-window result loads");
    assert!(in_window.truncated);
    assert_eq!(
        in_window.observables.len(),
        ace_service::MAX_TREE_OBSERVABLES as usize
    );

    let overflow = service
        .alert_result_tree(&reader, big_alert, overflow_res)
        .await;
    assert!(
        matches!(overflow, Err(ServiceError::NotFound(_))),
        "result past MAX_TREE_OBSERVABLES should return NotFound, got {overflow:?}"
    );
}
