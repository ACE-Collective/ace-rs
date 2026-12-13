use crate::common::*;
use chrono::{Duration as Span, NaiveDate};

fn enabled(db: &Db, days: u16) -> Service {
    service(db).with_workspace_metrics(ace_sdk::overlay::WorkspaceMetrics {
        enabled: true,
        retention_days: days.try_into().unwrap(),
    })
}

async fn monday(db: &Db) -> NaiveDate {
    sqlx::query_scalar("SELECT date_trunc('week', now() AT TIME ZONE 'UTC')::date - 7")
        .fetch_one(db.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn analytics_only_offers_complete_retained_weeks() {
    let test = TestDb::new().await;
    let db = test.db();
    let actor = admin(db).await;
    let service = enabled(db, 28);
    let last = monday(db).await;
    let report = service
        .workspace_analytics(&actor, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        report.weeks,
        [last, last - Span::weeks(1), last - Span::weeks(2)]
    );
    assert!(report.rows.is_empty());
    for date in [
        last - Span::weeks(3),
        last + Span::days(1),
        last + Span::weeks(1),
    ] {
        assert!(matches!(
            service.workspace_analytics(&actor, Some(date)).await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert!(
        enabled(db, 6)
            .workspace_analytics(&actor, None)
            .await
            .unwrap()
            .unwrap()
            .weeks
            .is_empty()
    );
}
// Each row describes one event for each of five analysts. Distinct sequence
// numbers carry distinct intervals, even when a request is retried.
type Event = (
    i32,
    i32,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<i32>,
);
async fn seed(db: &Db, scenarios: &[Event]) {
    sqlx::query(r#"
        WITH fixture(review,seq,phase,workspace,kind,outcome,bulk) AS (
             SELECT (e->>0)::int,(e->>1)::int,e->>2,e->>3,e->>4,e->>5,(e->>6)::int
             FROM jsonb_array_elements($1) AS e)
        INSERT INTO workspace_metrics.events (
            dedupe,version,recorded_at,expires_at,analyst,review_id,alert,alert_type,queue_class,
            workspace,workspace_version,is_default,screen,renderer,renderer_version,kind,outcome,
            bulk_count,has_comment,timing)
        SELECT uuid_send(gen_random_uuid()),1,
               date_trunc('week', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                   - interval '168 hours' + (review%2) * interval '24 hours' + seq * interval '1 second',
               now()+interval '30 days', md5(i::text)::uuid, md5(review::text || ':' || i)::uuid,
               md5(review::text)::uuid, 'email','default',workspace,2,workspace='classic',
               'preview',workspace,2,kind,outcome,bulk,kind='confirmation',
               CASE WHEN phase<>'' THEN jsonb_build_object('seq',seq,'phase',phase,
                   'first_ms',CASE WHEN phase='start' THEN 50 END,
                   'active_ms',CASE WHEN phase='submit' THEN 1000*i ELSE 0 END,
                   'wait_ms',i*10,'hidden_ms',90000,'idle_ms',120000) END
        FROM fixture CROSS JOIN generate_series(1,5) AS i"#).bind(json!(scenarios))
        .execute(db.pool()).await.unwrap();
}

const CONFIRMED: &[Event] = &[
    (1, 1, "start", "classic", "exposure", "", None),
    (1, 2, "submit", "classic", "investigation", "", None),
    (
        1,
        3,
        "",
        "classic",
        "confirmation",
        "false_positive",
        Some(1),
    ),
];
#[tokio::test]
async fn analytics_counts_only_active_intervals_and_committed_reviews() {
    let test = TestDb::new().await;
    let db = test.db();
    seed(db, CONFIRMED).await;
    let report = enabled(db, 28)
        .workspace_analytics(&admin(db).await, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.rows.len(), 1);
    let row = &report.rows[0];
    assert_eq!(row.completed, Some(5));
    assert_eq!(row.share_total, Some(5));
    let times = row.timing.as_ref().unwrap();
    assert_eq!(times.singles, 5);
    assert_eq!(times.per_hour, Some(1200.0));
    assert_eq!(times.wait_ms, 60.0);
    assert_eq!(times.first_ms, 50.0);
    let fp = times.false_positive.as_ref().unwrap();
    assert_eq!((fp.sample, fp.median_ms, fp.p90_ms), (5, 3000.0, 4600.0));
}

#[tokio::test]
async fn analytics_credits_the_commit_once_and_excludes_mixed_or_damaged_intervals() {
    let test = TestDb::new().await;
    let db = test.db();
    seed(db, CONFIRMED).await;
    seed(
        db,
        &[
            (2, 1, "start", "trial", "exposure", "", None),
            (2, 2, "switch", "classic", "exposure", "", None),
            (2, 3, "submit", "classic", "review", "", None),
            (
                2,
                4,
                "",
                "classic",
                "confirmation",
                "false_positive",
                Some(1),
            ),
            (3, 1, "start", "classic", "exposure", "", None),
            (3, 2, "submit", "classic", "review", "", None),
            (3, 3, "", "classic", "technical_outcome", "failed", Some(1)),
            (3, 3, "submit", "classic", "review", "", None),
            (
                3,
                4,
                "",
                "classic",
                "confirmation",
                "false_positive",
                Some(1),
            ),
            (4, 1, "start", "classic", "exposure", "", None),
            (4, 3, "submit", "classic", "review", "", None),
            (
                4,
                4,
                "",
                "classic",
                "confirmation",
                "false_positive",
                Some(1),
            ),
            (5, 1, "start", "classic", "exposure", "", None),
            (5, 2, "submit", "classic", "review", "", None),
            (5, 3, "", "classic", "correction", "reopened", Some(1)),
            (
                6,
                1,
                "",
                "classic",
                "confirmation",
                "false_positive",
                Some(1),
            ),
            (7, 1, "start", "classic", "exposure", "", None),
            (7, 2, "abandon", "classic", "review", "", None),
            (8, 1, "start", "classic", "exposure", "", None),
            (8, 2, "submit", "classic", "review", "", None),
            (8, 3, "", "classic", "technical_outcome", "failed", Some(1)),
            (
                9,
                1,
                "",
                "classic",
                "confirmation",
                "false_positive",
                Some(2),
            ),
            (
                9,
                2,
                "",
                "classic",
                "confirmation",
                "false_positive",
                Some(2),
            ),
            (10, 1, "", "trial", "preference_change", "saved", None),
            (
                11,
                1,
                "",
                "trial",
                "confirmation",
                "other_decision",
                Some(1),
            ),
        ],
    )
    .await;
    let report = enabled(db, 28)
        .workspace_analytics(&admin(db).await, None)
        .await
        .unwrap()
        .unwrap();
    let classic = report
        .rows
        .iter()
        .find(|r| r.group.workspace == "classic" && r.group.work == "single")
        .unwrap();
    assert_eq!(classic.completed, Some(30));
    assert_eq!(classic.share_total, Some(35));
    assert_eq!(classic.timing.as_ref().unwrap().singles, 5);
    assert_eq!(
        classic
            .timing
            .as_ref()
            .unwrap()
            .false_positive
            .as_ref()
            .unwrap()
            .sample,
        5
    );
    assert_eq!(classic.weekly, 5);
    assert_eq!(
        classic.daily,
        [
            Some(5),
            Some(5),
            Some(0),
            Some(0),
            Some(0),
            Some(0),
            Some(0)
        ]
    );
    assert_eq!(classic.returning, Some(5));
    assert_eq!(classic.mixed, Some(5));
    assert_eq!(classic.missing, Some(5));
    assert_eq!(classic.gaps, Some(5));
    assert_eq!(classic.abandoned, Some(5));
    assert_eq!(classic.incomplete, Some(5));
    assert_eq!(classic.errors, Some(10));
    assert_eq!(classic.comments, Some(25));
    assert_eq!(classic.corrections, Some(5));
    assert_eq!(classic.reopens, Some(5));
    assert_eq!(classic.investigations, Some(5));
    assert_eq!(classic.directions, [("trial to classic".to_owned(), 5)]);
    let choice = report
        .rows
        .iter()
        .find(|r| r.group.work == "preference")
        .unwrap();
    assert_eq!(choice.sessions, 5);
    let bulk = report.rows.iter().find(|r| r.group.work == "bulk").unwrap();
    assert_eq!(bulk.completed, Some(5));
    assert!(bulk.timing.is_none());
}

#[tokio::test]
async fn hidden_cohorts_and_sparse_outcomes_cannot_be_subtracted_from_totals() {
    let test = TestDb::new().await;
    let db = test.db();
    seed(db, CONFIRMED).await;
    seed(
        db,
        &[
            (2, 1, "", "trial", "confirmation", "false_positive", Some(1)),
            (3, 1, "", "classic", "correction", "reopened", Some(1)),
            (
                4,
                1,
                "",
                "expired",
                "confirmation",
                "false_positive",
                Some(1),
            ),
            (
                5,
                1,
                "",
                "recent",
                "confirmation",
                "false_positive",
                Some(1),
            ),
        ],
    )
    .await;
    sqlx::raw_sql(
        "
        DELETE FROM workspace_metrics.events WHERE (workspace='trial' OR kind='correction')
            AND analyst<>md5('1')::uuid;
        UPDATE workspace_metrics.events SET expires_at=now() WHERE workspace='expired';
        UPDATE workspace_metrics.events SET recorded_at=now() WHERE workspace='recent';",
    )
    .execute(db.pool())
    .await
    .unwrap();
    let report = enabled(db, 28)
        .workspace_analytics(&admin(db).await, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.rows.len(), 1);
    let row = &report.rows[0];
    assert_eq!(row.completed, Some(6));
    assert_eq!(row.share_total, Some(6));
    assert_eq!(row.corrections, None);
    assert_eq!(row.reopens, None);
    assert_eq!(row.comments, None);
    assert_eq!(row.missing, None);
    assert!(row.timing.is_none());
}

#[tokio::test]
async fn excessive_event_volume_never_returns_a_partial_week() {
    let test = TestDb::new().await;
    let db = test.db();
    sqlx::query(
        "INSERT INTO workspace_metrics.events (
            dedupe,version,recorded_at,expires_at,analyst,review_id,
            workspace,workspace_version,is_default,screen,renderer,renderer_version,kind)
        SELECT uuid_send(gen_random_uuid()),1,
               date_trunc('week', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 hour',
               now()+interval '30 days',gen_random_uuid(),gen_random_uuid(),
               'classic',1,true,'shell','classic',1,'preference_change'
        FROM generate_series(1,50001)",
    )
    .execute(db.pool())
    .await
    .unwrap();
    assert!(matches!(
        enabled(db, 28)
            .workspace_analytics(&admin(db).await, None)
            .await,
        Err(ServiceError::TooLarge(_))
    ));
}

#[tokio::test]
async fn a_rare_third_outcome_hides_its_siblings_and_their_derived_values() {
    let test = TestDb::new().await;
    let db = test.db();
    seed(db, CONFIRMED).await;
    seed(
        db,
        &[
            (2, 1, "abandon", "classic", "review", "", None),
            (3, 1, "start", "classic", "exposure", "", None),
            (4, 1, "", "trial", "correction", "reopened", Some(1)),
            (5, 1, "", "trial", "correction", "false_positive", Some(1)),
            (6, 1, "", "trial", "confirmation", "other_decision", Some(1)),
        ],
    )
    .await;
    sqlx::query("DELETE FROM workspace_metrics.events WHERE analyst<>md5('1')::uuid
        AND (kind='exposure' AND review_id IN (SELECT md5('3:'||i)::uuid FROM generate_series(1,5) i)
            OR outcome='false_positive' AND kind='correction')")
        .execute(db.pool()).await.unwrap();
    let report = enabled(db, 28)
        .workspace_analytics(&admin(db).await, None)
        .await
        .unwrap()
        .unwrap();
    let classic = report
        .rows
        .iter()
        .find(|r| r.group.workspace == "classic")
        .unwrap();
    assert_eq!(classic.sessions, 11);
    assert_eq!(classic.incomplete, None);
    assert_eq!(classic.abandoned, None);
    assert_eq!(classic.completed, None);
    assert_eq!(classic.share_total, None);
    assert!(classic.timing.is_none());
    let trial = report
        .rows
        .iter()
        .find(|r| r.group.workspace == "trial")
        .unwrap();
    assert_eq!(trial.completed, Some(11));
    assert_eq!(trial.corrections, None);
    assert_eq!(trial.reopens, None);
    assert_eq!(trial.share_total, Some(11));
}
