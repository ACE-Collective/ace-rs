use crate::common::*;
use ace_service::AlertObservableSummary;

#[tokio::test]
async fn reads_one_observable_of_an_alert_without_auditing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;

    let root = ace_core::tree::NewRoot {
        description: "Single observable alert".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates root");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("marks alerted");

    let ip_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, directives)
         VALUES ($1, 'ipv4', '198.51.100.7', 'Source IP', ARRAY['crawl', 'original_email'])
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("inserts ipv4");

    let fqdn_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value)
         VALUES ($1, 'fqdn', 'example.com')
         RETURNING id",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("inserts fqdn");

    let audits_before: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(db.pool())
        .await
        .expect("counts audits");

    let ip = service
        .alert_observable(&reader, root.id, ip_id)
        .await
        .expect("reads ipv4");
    assert_eq!(
        ip,
        AlertObservableSummary {
            alert_title: "Single observable alert".to_owned(),
            id: ip_id,
            kind: "ipv4".to_owned(),
            value: "198.51.100.7".to_owned(),
            directives: vec!["crawl".to_owned(), "original_email".to_owned()],
            display_type: Some("Source IP".to_owned()),
        }
    );
    assert_eq!(ip.display_label(), "Source IP (ipv4)");

    let fqdn = service
        .alert_observable(&reader, root.id, fqdn_id)
        .await
        .expect("reads fqdn");
    assert_eq!(
        fqdn,
        AlertObservableSummary {
            alert_title: "Single observable alert".to_owned(),
            id: fqdn_id,
            kind: "fqdn".to_owned(),
            value: "example.com".to_owned(),
            directives: Vec::new(),
            display_type: None,
        }
    );
    assert_eq!(fqdn.display_label(), "fqdn");

    let audits_after: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(db.pool())
        .await
        .expect("counts audits");
    assert_eq!(audits_after, audits_before);
}

#[tokio::test]
async fn rejects_non_alert_roots_missing_targets_and_unpermitted_actors() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let reader = holding(&service, db, "reader", &[("alert", "read")]).await;
    let nobody = holding(&service, db, "nobody", &[]).await;

    let alert_a = an_alert(db).await;
    let alert_b = an_alert(db).await;
    let unalerted = alert(db).await;

    let insert_obs = |root_id: Uuid, value: &'static str| async move {
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO analysis.observables (root_id, type, value)
             VALUES ($1, 'fqdn', $2)
             RETURNING id",
        )
        .bind(root_id)
        .bind(value)
        .fetch_one(db.pool())
        .await
        .expect("inserts observable")
    };
    let obs_a = insert_obs(alert_a, "a.example.com").await;
    let obs_b = insert_obs(alert_b, "b.example.com").await;
    let obs_unalerted = insert_obs(unalerted, "unalerted.example.com").await;

    for (label, root_id, obs_id) in [
        ("non-alert root", unalerted, obs_unalerted),
        ("missing alert", Uuid::new_v4(), obs_a),
        ("missing observable", alert_a, 999_999),
        ("observable from another alert", alert_a, obs_b),
    ] {
        let result = service.alert_observable(&reader, root_id, obs_id).await;
        assert!(
            matches!(result, Err(ServiceError::NotFound(_))),
            "{label}: expected NotFound, got {result:?}"
        );
    }

    for (label, root_id, obs_id) in [
        ("real alert", alert_a, obs_a),
        ("non-alert root", unalerted, obs_unalerted),
        ("missing alert", Uuid::new_v4(), 999_999),
    ] {
        let result = service.alert_observable(&nobody, root_id, obs_id).await;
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
