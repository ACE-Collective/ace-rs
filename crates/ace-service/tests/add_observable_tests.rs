use ace_service::{AddObservable, MAX_BULK_OBSERVABLE_ALERTS};

use crate::common::*;

struct IpStub;
impl Module for IpStub {
    const NAME: &'static str = "ip_stub";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Ipv4];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(IpStub)
    }
}

impl Lookup for IpStub {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

const UPLOAD_TO_SCANNER: ace_service::Directive =
    ace_service::Directive::new("upload_to_scanner", "upload to a scanning service");

struct AnalystIpOnly;
impl Module for AnalystIpOnly {
    const NAME: &'static str = "analyst_ip_only";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Ipv4];
    const REQUIRED_DIRECTIVES: &'static [&'static str] = &["upload_to_scanner"];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(AnalystIpOnly)
    }

    fn takes(_: &()) -> ace_sdk::takes::Takes {
        ace_sdk::takes::Takes::everything().and(
            ace_sdk::takes::Condition::directive_from(
                "upload_to_scanner",
                &[ace_sdk::directives::DirectiveSource::Analyst],
            ),
            "only when an analyst asked",
        )
    }
}

impl Lookup for AnalystIpOnly {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

struct FqdnStub;
impl Module for FqdnStub {
    const NAME: &'static str = "fqdn_stub";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(FqdnStub)
    }
}

impl Lookup for FqdnStub {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

fn obs_orchestrator() -> Orchestrator {
    let catalog = Catalog::new(vec![
        Manifest::lookup::<IpStub>(),
        Manifest::lookup::<AnalystIpOnly>(),
        Manifest::lookup::<FqdnStub>(),
        Manifest::lookup::<DispositionedStub>(),
    ]);
    Orchestrator::new(
        catalog,
        Modes::ace3()
            .with_module_in_mode("correlation", IpStub::NAME)
            .with_module_in_mode("correlation", AnalystIpOnly::NAME)
            .with_module_in_mode("correlation", FqdnStub::NAME),
    )
}

fn obs_service(db: &Db) -> Service {
    Service::new(db.clone(), obs_orchestrator())
        .with_actions(test_actions())
        .with_directives(
            ace_sdk::directives::directive_list(&[UPLOAD_TO_SCANNER]).expect("a valid list"),
        )
}

async fn seeded_alert(db: &Db, orchestrator: &Orchestrator) -> (Uuid, i64) {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let id = tree::upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::Fqdn, "initial.example.com"),
    )
    .await
    .expect("adds")
    .id;
    orchestrator.start(&mut tx, root.id).await.expect("starts");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    (root.id, id.0)
}

async fn task_state(db: &Db, root: Uuid, observable: i64, module: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT state::text FROM queue.tasks
             WHERE root_id = $1 AND observable_id = $2 AND module = $3",
    )
    .bind(root)
    .bind(observable)
    .bind(module)
    .fetch_optional(db.pool())
    .await
    .expect("reads")
}

async fn mode_of(db: &Db, root: Uuid) -> String {
    sqlx::query_scalar("SELECT analysis_mode FROM analysis.roots WHERE id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads")
}

#[tokio::test]
async fn adding_a_new_observable_queues_eligible_modules_and_records_analyst_source() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (root, initial) = seeded_alert(db, &obs_orchestrator()).await;
    let seen_at = chrono::DateTime::parse_from_rfc3339("2026-05-01T12:34:56Z")
        .expect("time")
        .with_timezone(&chrono::Utc);

    let added = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "198.51.100.42".to_owned(),
                time: Some(seen_at),
                directives: vec![
                    "upload_to_scanner".to_owned(),
                    "crawl".to_owned(),
                    "upload_to_scanner".to_owned(),
                ],
            },
        )
        .await
        .expect("adds observable");

    assert!(added.created);
    assert_eq!(added.kind, "ipv4");
    assert_eq!(added.value, "198.51.100.42");
    assert_eq!(added.time, Some(seen_at));
    assert_eq!(added.added_directives, ["upload_to_scanner", "crawl"]);
    assert_eq!(added.directives, ["upload_to_scanner", "crawl"]);
    assert_eq!(added.queued, 2, "ip_stub and analyst_ip_only");

    assert_eq!(
        task_state(db, root, added.id, IpStub::NAME)
            .await
            .as_deref(),
        Some("queued")
    );
    assert_eq!(
        task_state(db, root, added.id, AnalystIpOnly::NAME)
            .await
            .as_deref(),
        Some("queued")
    );

    let tree = svc.alert_tree(&actor, root).await.expect("reads tree");
    assert_eq!(tree.top, [initial, added.id]);
    let initial_obs = tree
        .observables
        .iter()
        .find(|o| o.id == initial)
        .expect("initial");
    assert_eq!(initial_obs.added_by, None);
    assert_eq!(initial_obs.added_at, None);
    let added_obs = tree
        .observables
        .iter()
        .find(|o| o.id == added.id)
        .expect("added");
    assert_eq!(
        added_obs.added_by.as_ref().and_then(|a| a.name.as_deref()),
        Some("alice")
    );
    assert!(added_obs.added_at.is_some());

    let sources: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT directive, source, added_by FROM analysis.directive_sources
             WHERE root_id = $1 AND observable_id = $2 ORDER BY directive",
    )
    .bind(root)
    .bind(added.id)
    .fetch_all(db.pool())
    .await
    .expect("reads sources");
    assert_eq!(
        sources,
        [
            ("crawl".to_owned(), "analyst".to_owned(), actor.to_string()),
            (
                "upload_to_scanner".to_owned(),
                "analyst".to_owned(),
                actor.to_string()
            ),
        ]
    );
}

#[tokio::test]
async fn adding_an_observable_to_a_dispositioned_alert_returns_it_to_correlation_mode() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (root, initial) = seeded_alert(db, &obs_orchestrator()).await;

    svc.disposition(&actor, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions");
    assert_eq!(mode_of(db, root).await, "dispositioned");
    assert_eq!(
        task_state(db, root, initial, FqdnStub::NAME)
            .await
            .as_deref(),
        Some("cancelled")
    );

    let added = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "203.0.113.9".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await
        .expect("adds observable");

    assert!(added.created);
    assert_eq!(added.queued, 2, "new ip_stub and requeued fqdn_stub");
    assert_eq!(mode_of(db, root).await, "correlation");
    assert_eq!(
        task_state(db, root, added.id, IpStub::NAME)
            .await
            .as_deref(),
        Some("queued")
    );
    assert_eq!(
        task_state(db, root, initial, FqdnStub::NAME)
            .await
            .as_deref(),
        Some("queued")
    );
    let disposition: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(disposition.as_deref(), Some("FALSE_POSITIVE"));
}

#[tokio::test]
async fn adding_an_existing_observable_merges_without_mislabelling_source() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (root, initial) = seeded_alert(db, &obs_orchestrator()).await;
    let seen_at = chrono::DateTime::parse_from_rfc3339("2026-05-02T00:00:00Z")
        .expect("time")
        .with_timezone(&chrono::Utc);

    let merged = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "fqdn".to_owned(),
                value: "initial.example.com".to_owned(),
                time: Some(seen_at),
                directives: vec!["crawl".to_owned()],
            },
        )
        .await
        .expect("merges");

    assert!(!merged.created);
    assert_eq!(merged.id, initial);
    assert_eq!(merged.time, Some(seen_at));
    assert_eq!(merged.added_directives, ["crawl"]);
    assert_eq!(merged.directives, ["crawl"]);

    let tree = svc.alert_tree(&actor, root).await.expect("reads tree");
    let obs = tree
        .observables
        .iter()
        .find(|o| o.id == initial)
        .expect("initial");
    assert_eq!(
        obs.added_by, None,
        "an existing submission observable must not be mislabeled as analyst-added"
    );
    let row = last_audit(db).await;
    assert_eq!(row.action, "add_observable");
    assert!(row.before.is_some());
    assert_eq!(row.details["created"], json!(false));
}

#[tokio::test]
async fn refused_add_observable_changes_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (root, _) = seeded_alert(db, &obs_orchestrator()).await;

    let reader = UserId(Uuid::from_u128(0xD1));
    exists(db, &Holder::User(reader)).await;
    for (major, minor) in [("alert", "read"), ("observable", "write")] {
        grant(db, &Holder::User(reader), major, minor, Effect::Allow).await;
    }
    let before_audit = audit_rows(db).await.len();

    // Permission check runs before input validation so an unauthorized actor learns nothing.
    assert!(matches!(
        svc.add_observable(
            &user(reader),
            root,
            &AddObservable {
                kind: "not_a_type".to_owned(),
                value: "".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "alert:write"
    ));

    for bad in [
        AddObservable {
            kind: "not_a_type".to_owned(),
            value: "1.2.3.4".to_owned(),
            time: None,
            directives: Vec::new(),
        },
        AddObservable {
            kind: "ipv4".to_owned(),
            value: "not-an-ip".to_owned(),
            time: None,
            directives: Vec::new(),
        },
        AddObservable {
            kind: "fqdn".to_owned(),
            value: "bad\0host.example".to_owned(),
            time: None,
            directives: Vec::new(),
        },
        AddObservable {
            kind: "ipv4".to_owned(),
            value: "198.51.100.1".to_owned(),
            time: None,
            directives: vec!["not_a_directive".to_owned()],
        },
        AddObservable {
            kind: "file".to_owned(),
            value: "a".repeat(64),
            time: None,
            directives: Vec::new(),
        },
    ] {
        assert!(
            matches!(
                svc.add_observable(&actor, root, &bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }

    let valid = AddObservable {
        kind: "ipv4".to_owned(),
        value: "198.51.100.1".to_owned(),
        time: None,
        directives: Vec::new(),
    };
    assert!(matches!(
        svc.add_observable(&actor, Uuid::new_v4(), &valid).await,
        Err(ServiceError::NotFound(_))
    ));

    let (not_alert, _) = seeded_alert(db, &obs_orchestrator()).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(not_alert)
        .execute(db.pool())
        .await
        .expect("unmakes alert");
    assert!(matches!(
        svc.add_observable(&actor, not_alert, &valid).await,
        Err(ServiceError::NotFound(_))
    ));

    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                    dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
             WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("freezes alert");
    assert!(matches!(
        svc.add_observable(&actor, root, &valid).await,
        Err(ServiceError::Conflict(ref why)) if why.contains("set only by ACE")
    ));

    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.observables WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    assert_eq!(count, 1);
    assert_eq!(audit_rows(db).await.len(), before_audit);
}

#[tokio::test]
async fn bulk_add_observable_adds_across_alerts_and_reports_per_alert_failures() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (open_alert, _) = seeded_alert(db, &obs_orchestrator()).await;
    let (disp_alert, _) = seeded_alert(db, &obs_orchestrator()).await;
    let (frozen_alert, _) = seeded_alert(db, &obs_orchestrator()).await;
    let missing_alert = Uuid::new_v4();

    svc.disposition(&actor, disp_alert, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions");
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                    dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
             WHERE id = $1",
    )
    .bind(frozen_alert)
    .execute(db.pool())
    .await
    .expect("freezes");

    let reader = UserId(Uuid::from_u128(0xD2));
    exists(db, &Holder::User(reader)).await;
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    assert!(matches!(
        svc.bulk_add_observable(
            &user(reader),
            &[],
            &AddObservable {
                kind: "bad".to_owned(),
                value: "".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "alert:write"
    ));

    let valid = AddObservable {
        kind: "ipv4".to_owned(),
        value: "198.51.100.77".to_owned(),
        time: None,
        directives: vec!["crawl".to_owned()],
    };
    assert!(matches!(
        svc.bulk_add_observable(&actor, &[], &valid).await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let too_many: Vec<Uuid> = (0..=MAX_BULK_OBSERVABLE_ALERTS)
        .map(|_| Uuid::new_v4())
        .collect();
    assert!(matches!(
        svc.bulk_add_observable(&actor, &too_many, &valid).await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        svc.bulk_add_observable(
            &actor,
            &[open_alert],
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "invalid".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await,
        Err(ServiceError::InvalidRequest(_))
    ));

    let result = svc
        .bulk_add_observable(
            &actor,
            &[
                open_alert,
                disp_alert,
                open_alert,
                missing_alert,
                frozen_alert,
            ],
            &valid,
        )
        .await
        .expect("bulk adds");

    assert_eq!(result.added.len(), 2);
    assert_eq!(result.added[0].alert, open_alert);
    assert_eq!(result.added[1].alert, disp_alert);
    assert_eq!(mode_of(db, disp_alert).await, "correlation");
    assert_eq!(result.failed.len(), 2);
    assert_eq!(result.failed[0].alert, missing_alert);
    assert_eq!(result.failed[1].alert, frozen_alert);
    assert!(result.failed[1].reason.contains("set only by ACE"));
}

#[tokio::test]
async fn bulk_add_observable_logs_failing_alert_and_progress_on_mid_batch_abort() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (first, _) = seeded_alert(db, &obs_orchestrator()).await;
    let (second, _) = seeded_alert(db, &obs_orchestrator()).await;
    let (third, _) = seeded_alert(db, &obs_orchestrator()).await;
    let (fourth, _) = seeded_alert(db, &obs_orchestrator()).await;
    let (fifth, _) = seeded_alert(db, &obs_orchestrator()).await;

    sqlx::raw_sql(
        "CREATE SEQUENCE analysis.fail_obs_seen;
             CREATE TABLE analysis.fail_obs_target (
                 root_id uuid NOT NULL,
                 message text NOT NULL,
                 signal boolean NOT NULL
             );
             CREATE FUNCTION analysis.fail_obs() RETURNS trigger AS $$
             DECLARE
                 target_msg text;
                 target_signal boolean;
             BEGIN
                 SELECT message, signal INTO target_msg, target_signal
                 FROM analysis.fail_obs_target
                 WHERE root_id = NEW.root_id
                 LIMIT 1;
                 IF FOUND THEN
                     IF target_signal THEN
                         PERFORM nextval('analysis.fail_obs_seen');
                     END IF;
                     RAISE EXCEPTION '%', target_msg;
                 END IF;
                 RETURN NEW;
             END;
             $$ LANGUAGE plpgsql;
             CREATE TRIGGER fail_obs_trigger
                 BEFORE INSERT ON analysis.observables
                 FOR EACH ROW EXECUTE FUNCTION analysis.fail_obs();",
    )
    .execute(db.pool())
    .await
    .expect("installs failure trigger");
    sqlx::query(
        "INSERT INTO analysis.fail_obs_target (root_id, message, signal)
             VALUES ($1, 'simulated observable insert failure', true),
                    ($2, 'simulated draining failure', false)",
    )
    .bind(second)
    .bind(third)
    .execute(db.pool())
    .await
    .expect("arms failure trigger");

    // Hold FOR UPDATE on first, third, and fourth so they stay in flight while second fails
    // first, and leave fifth in pending beyond MAX_BULK_CONCURRENCY (4).
    let mut locked = [first, third, fourth];
    locked.sort();
    let mut tx_a = db.begin().await.expect("begins holder tx");
    sqlx::query("SELECT id FROM analysis.roots WHERE id = ANY($1) ORDER BY id FOR UPDATE")
        .bind(&locked[..])
        .fetch_all(tx_a.conn())
        .await
        .expect("locks in-flight sibling roots");

    let (done_tx, done_rx) = tokio::sync::watch::channel(false);
    let captured = ace_testkit::LogCapture::this_thread();
    let bulk_fut = async {
        let res = svc
            .bulk_add_observable(
                &actor,
                &[first, second, third, fourth, fifth],
                &AddObservable {
                    kind: "ipv4".to_owned(),
                    value: "198.51.100.88".to_owned(),
                    time: None,
                    directives: Vec::new(),
                },
            )
            .await;
        done_tx.send_replace(true);
        res
    };
    let release_fut = async {
        let started = std::time::Instant::now();
        loop {
            if *done_rx.borrow() {
                tx_a.rollback().await.expect("rolls back holder tx");
                return;
            }
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(DISTINCT l.pid) FROM pg_locks l
                     JOIN pg_stat_activity a ON a.pid = l.pid
                     WHERE NOT l.granted AND a.datname = current_database()",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads pg_locks");
            let second_failed: bool =
                sqlx::query_scalar("SELECT is_called FROM analysis.fail_obs_seen")
                    .fetch_one(db.pool())
                    .await
                    .expect("reads failure sequence");
            let non_idle_others: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                     WHERE datname = current_database()
                       AND pid <> pg_backend_pid()
                       AND state <> 'idle'",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads pg_stat_activity");
            // tx_a (1) + the 3 blocked siblings (first, third, fourth) = 4 once second's
            // rollback completes.
            if waiting >= 3 && second_failed && non_idle_others == 4 {
                break;
            }
            // hang guard: in-flight siblings block on tx_a and second fails within milliseconds
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "mid-batch abort setup never settled (waiting={waiting}, second_failed={second_failed}, non_idle_others={non_idle_others})"
            );
            // polls pg_locks for the wait, the state this waits for
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Let bulk_fut poll second's finished error before releasing the blocked siblings.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        if *done_rx.borrow() {
            tx_a.rollback().await.expect("rolls back holder tx");
            return;
        }
        // Freeze fourth before committing tx_a so draining also tallies a per-alert Conflict.
        sqlx::query(
            "UPDATE analysis.roots
                 SET disposition = 'SIMULATED',
                     dispositioned_at = now(),
                     dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
                 WHERE id = $1",
        )
        .bind(fourth)
        .execute(tx_a.conn())
        .await
        .expect("freezes fourth while locked");
        tx_a.commit().await.expect("releases sibling locks");
    };

    let (result, ()) = tokio::join!(bulk_fut, release_fut);
    let err = result.expect_err("mid-batch database error aborts the bulk call");
    assert!(
        matches!(err, ServiceError::Orchestrator(OrchestratorError::Db(_))),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .contains("simulated observable insert failure"),
        "expected first abort error to be returned, got: {err}"
    );

    // First (already in flight) drained cleanly; second and third rolled back; fourth was
    // refused as frozen while draining; fifth was in pending and never started.
    let persisted: Vec<Uuid> = sqlx::query_scalar(
        "SELECT root_id FROM analysis.observables
             WHERE type = 'ipv4' AND value = '198.51.100.88'
             ORDER BY root_id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads persisted observables");
    assert_eq!(persisted, vec![first]);

    let audit_targets: Vec<String> = sqlx::query_scalar(
        "SELECT target_id FROM service.audit
             WHERE action = 'add_observable'
             ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads audit targets");
    assert_eq!(audit_targets.len(), 1, "{audit_targets:?}");
    assert!(
        audit_targets[0].starts_with(&format!("{first}/")),
        "expected only first's audit row, got {audit_targets:?}"
    );

    let logs = captured.text();
    assert!(
        logs.lines()
            .any(|line| line.contains("AUDIT: a write was recorded")
                && line.contains("action=\"add_observable\"")
                && line.contains(&format!("target=observable:{first}/"))),
        "missing AUDIT log for drained sibling {first} in:\n{logs}"
    );
    assert!(
        logs.lines().any(
            |line| line.contains("an analyst added an observable to an alert")
                && line.contains(&format!("root={first}"))
        ),
        "missing log_added record for drained sibling {first} in:\n{logs}"
    );
    assert!(
        logs.lines().any(|line| line.contains(" ERROR ")
            && line.contains(&format!("root={third}"))
            && line.contains("simulated draining failure")),
        "missing ERROR log for additional draining failure {third} in:\n{logs}"
    );

    let abort_line = logs
        .lines()
        .find(|line| line.contains("bulk add observable aborted on an alert"))
        .unwrap_or_else(|| panic!("missing abort error log in:\n{logs}"));
    for expected in [
        " ERROR ",
        &format!("root={second}"),
        &format!("actor={actor}"),
        "observable_type=ipv4",
        "added=1",
        "failed=1",
        "total=5",
        "simulated observable insert failure",
    ] {
        assert!(
            abort_line.contains(expected),
            "expected {expected:?} in abort log line: {abort_line}"
        );
    }
}

#[tokio::test]
async fn bulk_add_observable_checks_permission_once_prefilters_and_preserves_order_and_source_ip() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);

    let mut valid_alerts = Vec::new();
    for _ in 0..6 {
        let (id, _) = seeded_alert(db, &obs_orchestrator()).await;
        valid_alerts.push(id);
    }
    let (not_alert, _) = seeded_alert(db, &obs_orchestrator()).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(not_alert)
        .execute(db.pool())
        .await
        .expect("unmakes alert");
    let (frozen, _) = seeded_alert(db, &obs_orchestrator()).await;
    sqlx::query(
        "UPDATE analysis.roots SET disposition = 'SIMULATED', dispositioned_at = now(),
                    dispositioned_by = '{\"kind\": \"internal\", \"id\": \"svs\"}'
             WHERE id = $1",
    )
    .bind(frozen)
    .execute(db.pool())
    .await
    .expect("freezes alert");
    let missing = Uuid::new_v4();

    let batch = vec![
        valid_alerts[0],
        missing,
        valid_alerts[1],
        not_alert,
        valid_alerts[2],
        frozen,
        valid_alerts[3],
        valid_alerts[0], // duplicate
        valid_alerts[4],
        valid_alerts[5],
    ];
    let src: std::net::IpAddr = "198.51.100.99".parse().expect("ip");
    let captured = ace_testkit::LogCapture::this_thread();
    let done = ace_service::with_source_ip(
        Some(src),
        svc.bulk_add_observable(
            &actor,
            &batch,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "203.0.113.55".to_owned(),
                time: None,
                directives: vec!["crawl".to_owned()],
            },
        ),
    )
    .await
    .expect("bulk adds");

    // Exact input order is preserved across bounded concurrency and pre-filtering.
    let added_ids: Vec<Uuid> = done.added.iter().map(|e| e.alert).collect();
    assert_eq!(added_ids, valid_alerts);
    let failed_ids: Vec<Uuid> = done.failed.iter().map(|f| f.alert).collect();
    assert_eq!(failed_ids, vec![missing, not_alert, frozen]);
    assert!(done.failed[0].reason.contains(&missing.to_string()));
    assert!(done.failed[1].reason.contains(&not_alert.to_string()));
    assert!(done.failed[2].reason.contains("set only by ACE"));

    // Source IP task-local survives across all bulk writes.
    let src_ips: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT host(src_ip) FROM service.audit WHERE action = 'add_observable' ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads audit src_ips");
    assert_eq!(src_ips.len(), 6);
    assert!(
        src_ips
            .iter()
            .all(|ip| ip.as_deref() == Some("198.51.100.99")),
        "expected src_ip on every audit row: {src_ips:?}"
    );

    // Permission is checked once up front and missing/non-alert/frozen alerts are pre-filtered
    // without opening per-alert write transactions.
    let logs = captured.text();
    let perm_queries = logs
        .lines()
        .filter(|line| line.contains("FROM service.permissions"))
        .count();
    assert_eq!(
        perm_queries, 1,
        "expected 1 permission query for bulk_add_observable, saw {perm_queries}"
    );
    let root_locks = logs
        .lines()
        .filter(|line| line.contains("FROM analysis.roots WHERE id = $1 FOR UPDATE"))
        .count();
    assert_eq!(
        root_locks, 6,
        "expected only the 6 valid alerts to lock analysis.roots, saw {root_locks}"
    );
}

#[tokio::test]
async fn adding_an_email_delivery_observable_normalizes_and_refreshes_coverage() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db);
    let (root, _) = seeded_alert(db, &obs_orchestrator()).await;

    sqlx::query(
            "INSERT INTO queue.actions
               (kind, handler, observable_type, observable_value, action, status, result)
             VALUES ('remediation', 'email_remediator', 'email_delivery', $1, 'remove', 'COMPLETED', 'SUCCESS')",
        )
        .bind("<msg@example.com>|victim@example.com")
        .execute(db.pool())
        .await
        .expect("seeds remediation action");

    let before_count: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added before");

    let added = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "email_delivery".to_owned(),
                value: "msg@example.com|Victim@Example.COM".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await
        .expect("adds email_delivery");

    assert!(added.created);
    assert_eq!(added.kind, "email_delivery");
    assert_eq!(added.value, "<msg@example.com>|victim@example.com");

    let after_insert: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added after insert");
    assert_eq!(after_insert, before_count + 1);

    let coverage = svc
        .remediation_coverage(&actor, &[root])
        .await
        .expect("reads remediation coverage");
    let root_cov = coverage.get(&root).expect("coverage row persisted");
    assert_eq!(root_cov.total(), 1);
    assert_eq!(root_cov.state(), ace_service::CoverageState::Remediated);
    assert_eq!(root_cov.targets[0].recipient(), "victim@example.com");
    let states: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT state FROM queue.remediation_coverage_states WHERE root_id = $1 ORDER BY state",
        )
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("reads coverage states");
    assert_eq!(states, ["remediated"]);

    // Merging the same email_delivery again must not double-increment observables_added.
    let merged = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "email_delivery".to_owned(),
                value: "msg@example.com|victim@example.com".to_owned(),
                time: None,
                directives: vec!["crawl".to_owned()],
            },
        )
        .await
        .expect("merges email_delivery");
    assert!(!merged.created);
    let after_merge: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added after merge");
    assert_eq!(after_merge, before_count + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn add_observable_email_delivery_and_queue_remediations_do_not_deadlock() {
    static MAIL_REMEDIATOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
        ace_sdk::actions::ActionKind::Remediation,
        "mail_rem",
        "Mail Remediator",
        "test mail remediator",
        "email_delivery",
    );

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let actions =
        ace_core::actions::ActionCatalog::new(&[&MAIL_REMEDIATOR]).expect("valid catalog");
    let svc_add = Service::new(db.clone(), obs_orchestrator()).with_actions(actions.clone());
    let svc_rem = Service::new(db.clone(), obs_orchestrator()).with_actions(actions);
    let (root, _) = seeded_alert(db, &obs_orchestrator()).await;

    let delivery = "<add-obs-lock@example.com>|target@example.com";
    let before_count: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added before");

    // Hold level-1 exclusive lock on `delivery` so both `queue_remediations` and `add_observable`
    // block on level 1, then take the level-2 `analysis.roots` lock before committing so an
    // inverted lock order in `add_observable` deadlocks deterministically.
    let mut tx_hold = db.begin().await.expect("begins tx_hold");
    ace_core::remediation_coverage::lock_delivery_values_exclusive_in(&mut tx_hold, &[delivery])
        .await
        .expect("locks delivery exclusively");

    let actor_rem = actor.clone();
    let rem_handle = tokio::spawn(async move {
        svc_rem
            .queue_remediations(
                &actor_rem,
                ace_sdk::actions::RemediationAction::Remove,
                &[ace_service::TargetKey {
                    remediator: "mail_rem".to_owned(),
                    observable_type: "email_delivery".to_owned(),
                    observable_value: delivery.to_owned(),
                }],
            )
            .await
    });

    let actor_add = actor.clone();
    let add_handle = tokio::spawn(async move {
        svc_add
            .add_observable(
                &actor_add,
                root,
                &AddObservable {
                    kind: "email_delivery".to_owned(),
                    value: delivery.to_owned(),
                    time: None,
                    directives: Vec::new(),
                },
            )
            .await
    });

    let started = std::time::Instant::now();
    loop {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT l.pid) FROM pg_locks l
             JOIN pg_stat_activity a ON a.pid = l.pid
             WHERE NOT l.granted AND a.datname = current_database()",
        )
        .fetch_one(db.pool())
        .await
        .expect("reads pg_locks");
        if waiting >= 2 {
            break;
        }
        // hang guard: both transactions reach the level-1 advisory lock within milliseconds
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "expected both queue_remediations and add_observable to block on level-1 delivery lock (waiting={waiting})"
        );
        // polls pg_locks for the wait, the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Acquire level-2 `analysis.roots` while holding level-1 `delivery` so inverting level-1 and
    // level-2 in `add_observable` forms a deterministic AB-BA deadlock cycle.
    sqlx::query_scalar::<_, uuid::Uuid>(
        "SELECT id FROM analysis.roots WHERE id = $1 FOR KEY SHARE",
    )
    .bind(root)
    .fetch_one(tx_hold.conn())
    .await
    .expect("locks root FOR KEY SHARE while holding level-1 delivery lock");

    tx_hold.commit().await.expect("releases tx_hold");

    // hang guard: both transactions complete immediately once tx_hold commits
    let queued = tokio::time::timeout(Duration::from_secs(30), rem_handle)
        .await
        .expect("queue_remediations completes")
        .expect("join rem")
        .expect("queue_remediations succeeds");
    // hang guard: add_observable completes immediately once tx_hold commits
    let added = tokio::time::timeout(Duration::from_secs(30), add_handle)
        .await
        .expect("add_observable completes")
        .expect("join add")
        .expect("add_observable succeeds");
    assert_eq!(queued.len(), 1);
    assert!(added.created);

    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(db.pool())
        .await
        .expect("flushes pg stats");
    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads deadlocks");
    assert_eq!(
        deadlocks, 0,
        "add_observable and queue_remediations must not deadlock"
    );

    let after_count: i64 =
        sqlx::query_scalar("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added after");
    assert_eq!(after_count, before_count + 1);

    let coverage = obs_service(db)
        .remediation_coverage(&actor, &[root])
        .await
        .expect("reads remediation coverage");
    assert_eq!(
        coverage
            .get(&root)
            .expect("coverage row persisted")
            .filter_value(),
        "remediating"
    );
}

#[tokio::test]
async fn add_observable_runs_pre_hooks_before_eligibility_and_counts_requeued_tasks() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let overlay = ace_sdk::Overlay::from_yaml(
        r#"
hooks:
  observable_modifier:
    rules:
      - name: skip ip_stub on added ipv4
        uuid: 22222222-2222-4222-8222-222222222201
        phase: pre
        conditions: {observable_types: [ipv4], value_pattern: '^198\.51\.100\.10$'}
        actions: {exclude_analysis: [ip_stub], add_tags: [pre_hooked]}
      - name: reset fqdn_stub when re-touched
        uuid: 22222222-2222-4222-8222-222222222202
        phase: pre
        conditions: {observable_types: [fqdn], value_pattern: '^initial\.example\.com$'}
        actions: {reset_analysis: [fqdn_stub]}
"#,
    )
    .expect("valid overlay");
    let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
    let hooked_orchestrator = obs_orchestrator().with_hooks(hooks);
    let svc = Service::new(db.clone(), hooked_orchestrator)
        .with_actions(test_actions())
        .with_directives(
            ace_sdk::directives::directive_list(&[UPLOAD_TO_SCANNER]).expect("a valid list"),
        );
    let (root, initial) = seeded_alert(db, &obs_orchestrator()).await;

    // 1. Pre-hook excludes ip_stub and tags the newly added ipv4 before eligibility runs.
    let added = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "198.51.100.10".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await
        .expect("adds ipv4");
    assert!(added.created);
    assert_eq!(added.queued, 0, "ip_stub must be excluded by pre hook");
    assert_eq!(
        task_state(db, root, added.id, IpStub::NAME).await,
        None,
        "pre hook exclusion must apply before eligibility queues ip_stub"
    );
    let tags: Vec<String> =
        sqlx::query_scalar("SELECT tags FROM analysis.observables WHERE root_id = $1 AND id = $2")
            .bind(root)
            .bind(added.id)
            .fetch_one(db.pool())
            .await
            .expect("reads tags");
    assert!(tags.iter().any(|t| t == "pre_hooked"), "tags={tags:?}");

    // 2. Mark initial fqdn's fqdn_stub task done with no analysis.results row, then merge a
    // directive onto it so pre hook reset_analysis requeues the done task and counts it.
    sqlx::query(
        "UPDATE queue.tasks SET state = 'done'
             WHERE root_id = $1 AND observable_id = $2 AND module = $3",
    )
    .bind(root)
    .bind(initial)
    .bind(FqdnStub::NAME)
    .execute(db.pool())
    .await
    .expect("completes fqdn_stub without result");

    let merged = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "fqdn".to_owned(),
                value: "initial.example.com".to_owned(),
                time: None,
                directives: vec!["crawl".to_owned()],
            },
        )
        .await
        .expect("merges directive onto initial fqdn");
    assert!(!merged.created);
    assert_eq!(merged.id, initial);
    assert_eq!(
        task_state(db, root, initial, FqdnStub::NAME)
            .await
            .as_deref(),
        Some("queued"),
        "pre hook reset_analysis must requeue the done task with no result"
    );
    assert_eq!(
        merged.queued, 1,
        "pre.requeued tasks must be counted in ObservableAdded::queued"
    );
}

#[tokio::test]
async fn add_observable_updates_count_queues_search_notifies_watchers_and_logs_info() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let svc = obs_service(db).with_feed_settle(chrono::TimeDelta::zero());
    let (root, _) = seeded_alert(db, &obs_orchestrator()).await;

    let observables_added = || async {
        sqlx::query_scalar::<_, i64>("SELECT observables_added FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads observables_added")
    };
    let search_version = || async {
        sqlx::query_scalar::<_, i64>("SELECT version FROM search.due WHERE root_id = $1")
            .bind(root)
            .fetch_optional(db.pool())
            .await
            .expect("reads search.due")
    };

    let before_count = observables_added().await;
    sqlx::query("DELETE FROM search.due")
        .execute(db.pool())
        .await
        .expect("clears search.due");

    let mut watch = svc.watch_alert(&actor, root).await.expect("watches alert");
    let notifications = db.notifications();
    let deadline = Instant::now() + Duration::from_secs(60);
    while notifications.subscribers(ace_service::RESULTS_CHANNEL) < 1 {
        // hang guard: the listener subscribes when watch_alert starts; this only stops a
        // missing subscription from hanging the test
        assert!(Instant::now() < deadline, "the listener didn't subscribe");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let captured = ace_testkit::LogCapture::this_thread();
    let added = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "198.51.100.66".to_owned(),
                time: None,
                directives: Vec::new(),
            },
        )
        .await
        .expect("adds observable");
    assert!(added.created);

    // 1. Search re-indexing was requested while tasks are queued (completed.is_none()).
    assert_eq!(search_version().await, Some(1));
    // 2. analysis.roots.observables_added incremented on insert.
    assert_eq!(observables_added().await, before_count + 1);
    // 3. Open watch_alert woke from pg_notify('ace_rs_results', "{root}/observable").
    // hang guard: pg_notify wakes the watch immediately; this only bounds a missing notice
    tokio::time::timeout(Duration::from_secs(60), watch.changed())
        .await
        .expect("watch_alert wakes on add_observable");
    // 4. Structured INFO log includes root, observable, observable_type, created, queued, actor.
    let logs = captured.text();
    let info_line = logs
        .lines()
        .find(|line| line.contains("an analyst added an observable to an alert"))
        .unwrap_or_else(|| panic!("missing INFO log in:\n{logs}"));
    for expected in [
        " INFO ",
        &format!("root={root}"),
        &format!("observable={}", added.id),
        "observable_type=ipv4",
        "created=true",
        "queued=1",
        &format!("actor={actor}"),
    ] {
        assert!(
            info_line.contains(expected),
            "missing {expected:?} in INFO log: {info_line}"
        );
    }

    // Merging into an existing observable does not increment observables_added again.
    captured.clear();
    let merged = svc
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "198.51.100.66".to_owned(),
                time: None,
                directives: vec!["crawl".to_owned()],
            },
        )
        .await
        .expect("merges observable");
    assert!(!merged.created);
    assert_eq!(observables_added().await, before_count + 1);
    assert_eq!(search_version().await, Some(1));
    let merge_logs = captured.text();
    let merge_line = merge_logs
        .lines()
        .find(|line| line.contains("an analyst added an observable to an alert"))
        .unwrap_or_else(|| panic!("missing merge INFO log in:\n{merge_logs}"));
    assert!(merge_line.contains("created=false"), "{merge_line}");
}

pub(super) async fn add_observable_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let (root, _) = seeded_alert(db, &orchestrator()).await;
    let added = service(db)
        .add_observable(
            &actor,
            root,
            &AddObservable {
                kind: "ipv4".to_owned(),
                value: "198.51.100.5".to_owned(),
                time: None,
                directives: vec!["crawl".to_owned()],
            },
        )
        .await
        .expect("adds");
    assert!(added.created);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_observable".to_owned(),
            target: ("observable".to_owned(), format!("{root}/{}", added.id)),
            before: None,
            after: Some(json!({
                "type": "ipv4",
                "value": "198.51.100.5",
                "time": null,
                "directives": ["crawl"],
                "analysis_mode": "correlation",
            })),
            details: json!({
                "type": "ipv4",
                "value": "198.51.100.5",
                "created": true,
                "requested_directives": ["crawl"],
                "added_directives": ["crawl"],
                "queued": 1,
            }),
        }
    );
    row.action
}
