//! PLAN.md decision 31: the directives an analyst adds to an observable of an alert.

use crate::common::*;

/// A site's directive, such as `locate_file`.
const LOCATE_FILE: ace_service::Directive = ace_service::Directive::new(
    "locate_file",
    "locate the on-disk host(s) and path(s) of this file by its SHA256",
);

/// A module that requires the site's directive, as a site's file location resolver does.
struct Directed;

impl Module for Directed {
    const NAME: &'static str = "test_directed";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const REQUIRED_DIRECTIVES: &'static [&'static str] = &["locate_file"];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(Directed)
    }
}

impl Lookup for Directed {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

/// The tests' orchestrator, with `Directed` in correlation mode.
fn directed_orchestrator() -> Orchestrator {
    let catalog = Catalog::new(vec![
        Manifest::lookup::<CorrelationStub>(),
        Manifest::lookup::<DispositionedStub>(),
        Manifest::lookup::<Directed>(),
    ]);
    Orchestrator::new(
        catalog,
        Modes::ace3().with_module_in_mode("correlation", Directed::NAME),
    )
}

/// A service that lists the site's directive beside ace3's.
fn site_service(db: &Db) -> Service {
    Service::new(db.clone(), directed_orchestrator())
        .with_actions(test_actions())
        .with_directives(ace_sdk::directives::directive_list(&[LOCATE_FILE]).expect("a valid list"))
}

/// An alert with one fqdn, started under `orchestrator`, and that fqdn's id.
async fn directed_alert(db: &Db, orchestrator: &Orchestrator) -> (Uuid, i64) {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let added = tree::upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::Fqdn, "located.example.com"),
    )
    .await
    .expect("adds");
    orchestrator.start(&mut tx, root.id).await.expect("starts");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    (root.id, added.id.0)
}

/// A module's task on the observable, by its state.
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

/// ace3's `REQUIRED_DIRECTIVES`: a module that requires a directive gets no task until an analyst adds
/// it, then is queued in the same transaction, as ace3's engine runs it on the alert queued again.
#[tokio::test]
async fn an_added_directive_queues_the_module_that_requires_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let service = site_service(db);
    let (root, observable) = directed_alert(db, &directed_orchestrator()).await;
    assert_eq!(task_state(db, root, observable, Directed::NAME).await, None);

    let added = service
        .add_directives(&actor, root, observable, &["locate_file".to_owned()])
        .await
        .expect("adds");
    assert_eq!(added.added, ["locate_file"]);
    assert_eq!(added.directives, ["locate_file"]);
    assert_eq!(added.queued, 1);
    assert_eq!(
        task_state(db, root, observable, Directed::NAME)
            .await
            .as_deref(),
        Some("queued")
    );
    // asking again adds nothing and queues nothing new: the task is there
    let again = service
        .add_directives(&actor, root, observable, &["locate_file".to_owned()])
        .await
        .expect("adds");
    assert_eq!(again.added, Vec::<String>::new());
    assert_eq!(again.queued, 0);
}

/// ace3's `request_analyst_analysis`: a dispositioned alert goes back to correlation mode, so the
/// module the directive lets in runs, and so does what the disposition cancelled. The disposition
/// stays.
#[tokio::test]
async fn a_dispositioned_alert_is_analyzed_again_in_correlation_mode() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let service = site_service(db);
    let (root, observable) = directed_alert(db, &directed_orchestrator()).await;
    assert_eq!(
        task_state(db, root, observable, CorrelationStub::NAME)
            .await
            .as_deref(),
        Some("queued")
    );
    service
        .disposition(&actor, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions");
    assert_eq!(mode_of(db, root).await, "dispositioned");
    assert_eq!(
        task_state(db, root, observable, CorrelationStub::NAME)
            .await
            .as_deref(),
        Some("cancelled")
    );

    let added = service
        .add_directives(&actor, root, observable, &["locate_file".to_owned()])
        .await
        .expect("adds");
    assert_eq!(added.queued, 2, "the directed module and the cancelled one");
    assert_eq!(mode_of(db, root).await, "correlation");
    for module in [Directed::NAME, CorrelationStub::NAME] {
        assert_eq!(
            task_state(db, root, observable, module).await.as_deref(),
            Some("queued"),
            "{module}"
        );
    }
    let disposition: Option<String> =
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(disposition.as_deref(), Some("FALSE_POSITIVE"));
}

/// What's refused changes nothing and has no row: a directive the binary doesn't list (the site's,
/// in a binary without it), none, an actor without `observable:write`, a root that isn't an alert, an
/// observable it doesn't have, and an alert only ACE dispositions.
#[tokio::test]
async fn a_refused_directive_changes_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let (root, observable) = directed_alert(db, &directed_orchestrator()).await;
    let builtin = Service::new(db.clone(), directed_orchestrator());
    let site = site_service(db);
    let reader = UserId(Uuid::from_u128(0xC1));
    exists(db, &Holder::User(reader)).await;
    for (major, minor) in [("alert", "read"), ("alert", "write")] {
        grant(db, &Holder::User(reader), major, minor, Effect::Allow).await;
    }
    let rows = audit_rows(db).await.len();
    let before = directive_state(db, root, observable).await;
    let one = |name: &str| vec![name.to_owned()];

    let unlisted = builtin
        .add_directives(&actor, root, observable, &one("locate_file"))
        .await;
    assert!(
        matches!(&unlisted, Err(ServiceError::InvalidRequest(why))
            if why.starts_with("not a directive an analyst may add: \"locate_file\"")),
        "{unlisted:?}"
    );
    for refused in [one("exclude_all"), one("Crawl"), Vec::new()] {
        assert!(
            matches!(
                site.add_directives(&actor, root, observable, &refused)
                    .await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{refused:?}"
        );
    }
    assert!(matches!(
        site.add_directives(&user(reader), root, observable, &one("crawl"))
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "observable:write"
    ));
    assert!(matches!(
        site.add_directives(&actor, Uuid::new_v4(), observable, &one("crawl"))
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        site.add_directives(&actor, root, observable + 1_000_000, &one("crawl"))
            .await,
        Err(ServiceError::NotFound(_))
    ));
    let (not_alert, its_observable) = directed_alert(db, &directed_orchestrator()).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = NULL WHERE id = $1")
        .bind(not_alert)
        .execute(db.pool())
        .await
        .expect("unmakes the alert");
    assert!(matches!(
        site.add_directives(&actor, not_alert, its_observable, &one("crawl"))
            .await,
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
    .expect("dispositions it as ACE would");
    let frozen = site
        .add_directives(&actor, root, observable, &one("locate_file"))
        .await;
    assert!(
        matches!(&frozen, Err(ServiceError::Conflict(why)) if why.contains("set only by ACE")),
        "{frozen:?}"
    );
    let (directives, mode, _) = directive_state(db, root, observable).await;
    assert_eq!((directives, mode), (before.0, before.1));
    assert_eq!(audit_rows(db).await.len(), rows, "no refusal has a row");
}

pub(crate) async fn add_directives_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let (root, observable) = directed_alert(db, &orchestrator()).await;
    let added = service(db)
        .add_directives(
            &actor,
            root,
            observable,
            &[
                "crawl".to_owned(),
                "extract_urls".to_owned(),
                "crawl".to_owned(),
            ],
        )
        .await
        .expect("adds");
    assert_eq!(added.added, ["crawl", "extract_urls"]);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_directives".to_owned(),
            target: ("observable".to_owned(), format!("{root}/{observable}")),
            before: Some(json!({"directives": [], "analysis_mode": "correlation"})),
            after: Some(json!({
                "directives": ["crawl", "extract_urls"],
                "analysis_mode": "correlation",
            })),
            details: json!({
                "type": "fqdn",
                "value": "located.example.com",
                "requested": ["crawl", "extract_urls"],
                "added": ["crawl", "extract_urls"],
                "queued": 0,
            }),
        }
    );
    row.action
}

/// `upload_to_scanner`, a directive whose module sends a file out of ACE, as a site's upload to a scanning service.
const UPLOAD_TO_SCANNER: ace_service::Directive =
    ace_service::Directive::new("upload_to_scanner", "upload the file to a scanning service");

/// A module that takes `upload_to_scanner` only from an analyst (PLAN.md decision 44).
struct AnalystOnly;

impl Module for AnalystOnly {
    const NAME: &'static str = "test_analyst_only";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const REQUIRED_DIRECTIVES: &'static [&'static str] = &["upload_to_scanner"];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(AnalystOnly)
    }

    fn takes(_: &()) -> ace_sdk::takes::Takes {
        ace_sdk::takes::Takes::everything().and(
            ace_sdk::takes::Condition::directive_from(
                "upload_to_scanner",
                &[ace_sdk::directives::DirectiveSource::Analyst],
            ),
            "no analyst asked for an upload",
        )
    }
}

impl Lookup for AnalystOnly {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

fn analyst_only_orchestrator() -> Orchestrator {
    Orchestrator::new(
        Catalog::new(vec![Manifest::lookup::<AnalystOnly>()]),
        Modes::ace3().with_module_in_mode("correlation", AnalystOnly::NAME),
    )
}

/// Each directive's sources, as (directive, source, who), in that order.
async fn sources_of(db: &Db, root: Uuid, observable: i64) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT directive, source, added_by FROM analysis.directive_sources
         WHERE root_id = $1 AND observable_id = $2 ORDER BY directive, source, added_by",
    )
    .bind(root)
    .bind(observable)
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

fn source(directive: &str, source: &str, by: &str) -> (String, String, String) {
    (directive.to_owned(), source.to_owned(), by.to_owned())
}

/// PLAN.md decision 44: a module that takes a directive only from an analyst gets no task for it
/// from a hunt, a submission or another module, though the observable has it and its required
/// directive is met; an analyst's Add Directive queues it, although the observable had the
/// directive already, and records who asked.
#[tokio::test]
async fn a_directive_only_an_analyst_s_request_acts_on() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let orchestrator = analyst_only_orchestrator();
    let service = Service::new(db.clone(), analyst_only_orchestrator()).with_directives(
        ace_sdk::directives::directive_list(&[UPLOAD_TO_SCANNER]).expect("a valid list"),
    );
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let stamped = NewObservable {
        directives: vec!["upload_to_scanner".to_owned()],
        ..NewObservable::new(ObservableKind::Fqdn, "upload.example.com")
    };
    let id = tree::upsert_observable(&mut tx, root.id, &stamped)
        .await
        .expect("adds")
        .id;
    for from in [
        tree::DirectivesFrom::hunt("splunk/hunt"),
        tree::DirectivesFrom::submission("api_key:9"),
        tree::DirectivesFrom::module("some_module"),
    ] {
        tree::record_directive_sources(&mut tx, root.id, id, &stamped.directives, from)
            .await
            .expect("records");
    }
    orchestrator.start(&mut tx, root.id).await.expect("starts");
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    assert_eq!(task_state(db, root.id, id.0, AnalystOnly::NAME).await, None);
    // a pass of its own changes nothing: no source is an analyst's
    let mut tx = db.begin().await.expect("begins");
    let queued = orchestrator
        .new_pass(&mut tx, root.id, "correlation")
        .await
        .expect("passes");
    tx.commit().await.expect("commits");
    assert_eq!(queued.len(), 0);

    let added = service
        .add_directives(&actor, root.id, id.0, &["upload_to_scanner".to_owned()])
        .await
        .expect("adds");
    assert_eq!(added.added, Vec::<String>::new(), "it had the directive");
    assert_eq!(added.directives, ["upload_to_scanner"]);
    assert_eq!(added.queued, 1);
    assert_eq!(
        task_state(db, root.id, id.0, AnalystOnly::NAME)
            .await
            .as_deref(),
        Some("queued")
    );
    assert_eq!(
        sources_of(db, root.id, id.0).await,
        [
            source("upload_to_scanner", "analyst", &actor.to_string()),
            source("upload_to_scanner", "hunt", "splunk/hunt"),
            source("upload_to_scanner", "module", "some_module"),
            source("upload_to_scanner", "submission", "api_key:9"),
        ]
    );
}

/// PLAN.md decision 44: a hunt's run records its observables' directives as the hunt's, by its
/// type and name as its audit row names it, and the API's submission as its submitter's.
#[tokio::test]
async fn a_hunt_s_and_a_submission_s_directives_are_theirs() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (bucket, _cache) = bucket(db).await;
    let mut hit = hunt_submission();
    hit.origin.observables[0].directives = vec!["upload_to_scanner".to_owned()];
    let recorded = service(db)
        .record_hunt_run(
            &hunter(),
            &bucket,
            &hunt_run(HuntState::default(), vec![hit]),
        )
        .await
        .expect("records");
    let root = recorded.roots[0];
    let ip = observable_id(db, root, "10.1.2.3").await;
    assert_eq!(
        sources_of(db, root, ip).await,
        [source("upload_to_scanner", "hunt", "splunk/hunt")]
    );

    let actor = admin(db).await;
    let submission = Submission {
        description: "a submission".to_owned(),
        analysis_mode: Some("analysis".to_owned()),
        event_time: None,
        observables: vec![ace_core::submit::SubmittedObservable {
            kind: ObservableKind::Fqdn,
            value: "submitted.example.com".to_owned(),
            time: None,
            tags: Vec::new(),
            directives: vec!["upload_to_scanner".to_owned(), "crawl".to_owned()],
            exclude_modules: Vec::new(),
        }],
        file_yara_meta: Default::default(),
    };
    let root = service(db)
        .submit(&actor, &bucket, &submission, &[])
        .await
        .expect("submits")
        .uuid;
    let fqdn = observable_id(db, root, "submitted.example.com").await;
    let by = actor.to_string();
    assert_eq!(
        sources_of(db, root, fqdn).await,
        [
            source("crawl", "submission", &by),
            source("upload_to_scanner", "submission", &by),
        ]
    );
}
