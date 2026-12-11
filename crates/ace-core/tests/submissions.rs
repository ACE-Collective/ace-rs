//! PLAN.md 2.28's Done check, from the core's side since 5.5: a submission creates a root in its mode
//! with its observables and files, each file is in the bucket held by the root, and the root's first
//! tasks are queued. One that names a mode that doesn't exist, or can't be stored, writes nothing.
//! The HTTP endpoint, its key and who is recorded are `ace-api`'s and `ace-service`'s tests. The
//! lease API's server answers the stack's healthcheck (2.29).

use ace_core::api::{Api, ApiConfig, PoolAccess};
use ace_core::bucket::{ALERT_FILES, Bucket, BucketSettings};
use ace_core::db::Isolation;
use ace_core::eligibility::Catalog;
use ace_core::modes::Modes;
use ace_core::orchestrator::Orchestrator;
use ace_core::submit::{self, Submission, SubmitError, SubmittedFile};
use ace_core::testing::TestDb;
use ace_results::{AlertPath, Sha256};
use ace_store::{BucketConfig, NodeCache, Store};
use serde_json::{Value, json};
use sha2::Digest;
use uuid::Uuid;

struct Stack {
    test_db: TestDb,
    bucket: Bucket,
    orchestrator: Orchestrator,
    _cache: tempfile::TempDir,
}

async fn stack() -> Stack {
    let test_db = TestDb::new().await;
    let cache = tempfile::tempdir().expect("a cache directory");
    let store = Store::new(
        &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
        NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
    )
    .await;
    let bucket = Bucket::new(test_db.db().clone(), store, BucketSettings::default());
    let catalog = Catalog::new([
        ace_mod_email::MANIFEST,
        ace_mod_archive::MANIFEST,
        ace_mod_yara::MANIFEST,
        ace_mod_rdap::MANIFEST,
    ]);
    Stack {
        test_db,
        bucket,
        orchestrator: Orchestrator::new(catalog, Modes::ace3()),
        _cache: cache,
    }
}

/// What `ace_service::Service::submit` does with the core, without the actor: parse the submission
/// as the endpoint does, spool the files, then prepare and create the root in one transaction.
async fn submit(
    stack: &Stack,
    analysis: &Value,
    files: &[(&str, &[u8])],
) -> Result<(Uuid, Vec<i64>), SubmitError> {
    let submission: Submission = serde_json::from_value(analysis.clone())
        .map_err(|e| SubmitError::Invalid(e.to_string()))?;
    let mut spooled = Vec::new();
    for (name, bytes) in files {
        spooled.push(SubmittedFile {
            path: AlertPath::new((*name).to_owned()).expect("a path"),
            spooled: stack
                .bucket
                .store()
                .spool_bytes(bytes)
                .await
                .expect("spools"),
        });
    }
    let root = submit::prepare(
        &stack.orchestrator,
        &submission,
        &submit::Origin::default(),
        &spooled,
    )?;
    let (root, submission, spooled) = (&root, &submission, &spooled);
    let queued = stack
        .test_db
        .db()
        .transaction(Isolation::ReadCommitted, |tx| {
            Box::pin(async move {
                submit::create(
                    tx,
                    &stack.bucket,
                    &stack.orchestrator,
                    root,
                    submission,
                    &submit::Origin::default(),
                    spooled,
                    ace_core::tree::DirectivesFrom::submission("api_key:1"),
                )
                .await
            })
        })
        .await?;
    Ok((root.id, queued.into_iter().map(|id| id.0).collect()))
}

async fn roots(stack: &Stack) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM analysis.roots")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("counts")
}

fn sample(name: &str) -> Vec<u8> {
    std::fs::read(
        ace_testkit::manifest_dir()
            .join("../../samples/ace3")
            .join(name),
    )
    .expect("the sample")
}

#[tokio::test]
async fn a_submitted_file_is_in_the_bucket_and_its_tasks_are_queued() {
    let stack = stack().await;
    let email = sample("email/pdf_attachment.email.rfc822");
    let sha256 = Sha256(sha2::Sha256::digest(&email).into());
    let analysis = json!({
        "description": "a test submission",
        "analysis_mode": "email",
        "event_time": "2026-11-01T12:00:00Z",
        "observables": [
            {"type": "fqdn", "value": "www.example.com", "tags": ["submitted"]},
        ],
    });
    let (root, queued) = submit(&stack, &analysis, &[("email.rfc822", &email)])
        .await
        .expect("submits");

    let pool = stack.test_db.db().pool();
    let (mode, description, event_time_source): (String, String, String) = sqlx::query_as(
        "SELECT analysis_mode, description, event_time_source::text FROM analysis.roots
         WHERE id = $1",
    )
    .bind(root)
    .fetch_one(pool)
    .await
    .expect("the root");
    assert_eq!(
        (
            mode.as_str(),
            description.as_str(),
            event_time_source.as_str()
        ),
        ("email", "a test submission", "event")
    );

    // the file: in the bucket, its row in alert_files held by the root, at its path
    assert!(
        stack
            .bucket
            .store()
            .exists(ALERT_FILES, &sha256)
            .await
            .expect("asks the bucket"),
        "the email's bytes are in the bucket"
    );
    let holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_all(pool)
    .await
    .expect("the holds");
    assert_eq!(holds, [("root".to_owned(), root.to_string())]);
    let path: String = sqlx::query_scalar("SELECT path FROM analysis.files WHERE root_id = $1")
        .bind(root)
        .fetch_one(pool)
        .await
        .expect("the file's record");
    assert_eq!(path, "email.rfc822");

    // its tasks: the email mode's file modules on the file that take it; RDAP isn't in the email
    // mode. The archive module declines a file of an email by its path, and the email module one
    // file_type hasn't called an email, and this catalog has no file_type (PLAN.md decision 23)
    let tasks: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT t.id, t.module, o.type, t.state::text FROM queue.tasks t
         JOIN analysis.observables o ON o.id = t.observable_id
         WHERE t.root_id = $1 ORDER BY t.module",
    )
    .bind(root)
    .fetch_all(pool)
    .await
    .expect("the tasks");
    let described: Vec<(&str, &str, &str)> = tasks
        .iter()
        .map(|(_, m, t, s)| (m.as_str(), t.as_str(), s.as_str()))
        .collect();
    assert_eq!(described, [("yara_scanner_v3_4", "file", "queued")]);
    let mut ids: Vec<i64> = tasks.iter().map(|(id, ..)| *id).collect();
    let mut queued = queued;
    ids.sort_unstable();
    queued.sort_unstable();
    assert_eq!(queued, ids, "the answer lists the queued tasks");
    let observable: (String, Vec<String>) = sqlx::query_as(
        "SELECT value, tags FROM analysis.observables WHERE root_id = $1 AND type = 'fqdn'",
    )
    .bind(root)
    .fetch_one(pool)
    .await
    .expect("the fqdn");
    assert_eq!(
        observable,
        ("www.example.com".to_owned(), vec!["submitted".to_owned()])
    );
}

#[tokio::test]
async fn a_submission_can_say_what_its_files_are_for_yara() {
    let stack = stack().await;
    let analysis = json!({
        "description": "x",
        "analysis_mode": "email",
        "file_yara_meta": {"a.zip": ["type=email.attachment"]},
    });
    let (root, _) = submit(&stack, &analysis, &[("a.zip", b"zip"), ("b.txt", b"text")])
        .await
        .expect("submits");
    let files: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT path, yara_meta FROM analysis.files WHERE root_id = $1 ORDER BY path",
    )
    .bind(root)
    .fetch_all(stack.test_db.db().pool())
    .await
    .expect("the files");
    assert_eq!(
        files,
        [
            ("a.zip".to_owned(), vec!["type=email.attachment".to_owned()]),
            ("b.txt".to_owned(), vec![]),
        ]
    );

    // a path that wasn't submitted, or a tag that isn't one, writes nothing
    let before = roots(&stack).await;
    let not_submitted = json!({"description": "x", "file_yara_meta": {"c.zip": ["type=x"]}});
    let refused = submit(&stack, &not_submitted, &[("a.zip", b"zip")]).await;
    assert!(
        matches!(&refused, Err(SubmitError::Invalid(why)) if why.contains("c.zip")),
        "{refused:?}"
    );
    let not_a_tag = json!({"description": "x", "file_yara_meta": {"a.zip": ["no equals"]}});
    let refused = submit(&stack, &not_a_tag, &[("a.zip", b"zip")]).await;
    assert!(
        matches!(refused, Err(SubmitError::Invalid(_))),
        "{refused:?}"
    );
    assert_eq!(roots(&stack).await, before);
}

#[tokio::test]
async fn a_submission_with_an_unknown_mode_or_a_nul_writes_nothing() {
    let stack = stack().await;
    let unknown = json!({"description": "x", "analysis_mode": "no_such_mode"});
    let refused = submit(&stack, &unknown, &[("a.txt", b"hello")]).await;
    assert_eq!(
        refused.map_err(|e| e.to_string()),
        Err("no analysis mode \"no_such_mode\"".to_owned())
    );
    let nul = json!({"description": "a\0b"});
    let refused = submit(&stack, &nul, &[("a.txt", b"hello")]).await;
    assert_eq!(
        refused.map_err(|e| e.to_string()),
        Err("a submission can't hold a NUL character".to_owned())
    );
    let extra = json!({"description": "x", "colour": "red"});
    assert!(
        submit(&stack, &extra, &[]).await.is_err(),
        "an unknown key is refused"
    );
    assert_eq!(roots(&stack).await, 0);
    let objects: i64 = sqlx::query_scalar("SELECT count(*) FROM store.objects")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(objects, 0);
}

#[tokio::test]
async fn a_submission_without_a_mode_gets_the_default_mode() {
    let stack = stack().await;
    let analysis = json!({
        "description": "just an fqdn",
        "observables": [{"type": "fqdn", "value": "example.com"}],
    });
    let (root, _) = submit(&stack, &analysis, &[]).await.expect("submits");
    let mode: String = sqlx::query_scalar("SELECT analysis_mode FROM analysis.roots WHERE id = $1")
        .bind(root)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("the root");
    assert_eq!(mode, "analysis");
    // RDAP runs on an fqdn in the analysis mode, which has the correlation group
    let tasks: Vec<String> =
        sqlx::query_scalar("SELECT module FROM queue.tasks WHERE root_id = $1")
            .bind(root)
            .fetch_all(stack.test_db.db().pool())
            .await
            .expect("the tasks");
    assert_eq!(tasks, ["rdap_analyzer"]);
}

#[tokio::test]
async fn the_health_endpoint_answers_without_a_token() {
    let stack = stack().await;
    let api = Api::new(
        stack.test_db.db().clone(),
        stack.bucket.clone(),
        stack.orchestrator.clone(),
        ApiConfig::new(vec![PoolAccess::new("parsers", "a-token", Vec::new())]),
    )
    .await
    .expect("the API starts");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    let server = tokio::spawn(ace_core::api::serve(listener, api, std::future::pending()));
    let response = reqwest::get(format!("{url}/healthz"))
        .await
        .expect("answers");
    assert_eq!(response.status(), 200);
    let gone = reqwest::Client::new()
        .post(format!("{url}/api/analysis/v1/submit"))
        .send()
        .await
        .expect("answers");
    assert_eq!(
        gone.status(),
        404,
        "submissions are ace-api's, on its own listener"
    );
    server.abort();
}

/// PLAN.md decision 32 part (b): a root's pivot links, such as a hunt's, come with its origin and are
/// stored on it; a submission whose origin holds a link ace-rs can't show (not `https://`, an icon that
/// isn't a name, past the bound) is refused and writes nothing. A result's links land with it.
#[tokio::test]
async fn a_root_and_a_result_keep_their_pivot_links() {
    let stack = stack().await;
    let submission: Submission =
        serde_json::from_value(json!({"description": "linked", "analysis_mode": "analysis"}))
            .expect("a submission");
    let link = ace_results::PivotLink::new("https://hunt.example.com/search?q=1", "Search")
        .with_icon("splunk");
    let origin = submit::Origin {
        pivot_links: vec![link.clone()],
        ..submit::Origin::default()
    };
    for (bad, why) in [
        (
            ace_results::PivotLink::new("http://hunt.example.com/", "Plain"),
            "https",
        ),
        (link.clone().with_icon("data:image/png;base64,AAAA"), "icon"),
    ] {
        let refused = submit::prepare(
            &stack.orchestrator,
            &submission,
            &submit::Origin {
                pivot_links: vec![bad],
                ..submit::Origin::default()
            },
            &[],
        );
        assert!(
            matches!(&refused, Err(SubmitError::Invalid(e)) if e.contains("pivot link")),
            "{why}: {refused:?}"
        );
    }
    let many = submit::Origin {
        pivot_links: vec![link.clone(); ace_results::MAX_PIVOT_LINKS + 1],
        ..submit::Origin::default()
    };
    assert!(submit::prepare(&stack.orchestrator, &submission, &many, &[]).is_err());
    let root = submit::prepare(&stack.orchestrator, &submission, &origin, &[]).expect("prepares");
    let db = stack.test_db.db();
    let mut tx = db.begin().await.expect("begins");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root,
        &submission,
        &origin,
        &[],
        ace_core::tree::DirectivesFrom::hunt("a hunt"),
    )
    .await
    .expect("creates");
    let fqdn = ace_core::tree::upsert_observable(
        &mut tx,
        root.id,
        &ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "example.com"),
    )
    .await
    .expect("adds");
    let result: ace_results::ResultEnvelope<Value> = serde_json::from_value(json!({
        "analysis_type": "example_line_stats", "schema_version": 1, "details": {},
        "pivot_links": [{"url": "https://rdap.example.com/d/1", "text": "RDAP"}],
    }))
    .expect("a result");
    ace_core::tree::insert_result(&mut tx, root.id, fqdn.id, "rdap_analyzer", &result)
        .await
        .expect("stores");
    tx.commit().await.expect("commits");
    let stored: Value = sqlx::query_scalar("SELECT pivot_links FROM analysis.roots WHERE id = $1")
        .bind(root.id)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(
        stored,
        json!([{"url": "https://hunt.example.com/search?q=1", "text": "Search", "icon": "splunk"}])
    );
    let stored: Value =
        sqlx::query_scalar("SELECT pivot_links FROM analysis.results WHERE root_id = $1")
            .bind(root.id)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(
        stored,
        json!([{"url": "https://rdap.example.com/d/1", "text": "RDAP"}])
    );
}

/// PLAN.md decision 54. A root submitted in correlation mode is an alert at once, with or without a
/// detection, as ace3's `remote_node` and its API call `ALERT` on one; in a detectable mode a submitted
/// detection makes it an alert in correlation mode, as ace3's engine moves any root with detection
/// points there; in a mode that isn't detectable it doesn't; and with neither, a root isn't an alert.
/// A submitter's tags are the root's own, each once, an empty one left out.
#[tokio::test]
async fn a_correlation_root_or_a_submitted_detection_is_an_alert_and_tags_are_the_root_s() {
    let stack = stack().await;
    let db = stack.test_db.db();
    let detected = || {
        let mut url = ace_results::NewObservable::new(
            ace_results::ObservableKind::Url,
            "https://feed.example.com/a",
        );
        url.detections.push(ace_results::Detection {
            description: "always-relevant intel source: feed".to_owned(),
            details: None,
            queue: None,
            signature_uuid: None,
            signature_version: None,
            signature_family: None,
        });
        url
    };
    let make = |mode: &'static str, origin: submit::Origin| {
        let stack = &stack;
        async move {
            let submission: Submission = serde_json::from_value(
                json!({"description": format!("in {mode}"), "analysis_mode": mode}),
            )
            .expect("a submission");
            let root =
                submit::prepare(&stack.orchestrator, &submission, &origin, &[]).expect("prepares");
            let mut tx = stack.test_db.db().begin().await.expect("begins");
            submit::create(
                &mut tx,
                &stack.bucket,
                &stack.orchestrator,
                &root,
                &submission,
                &origin,
                &[],
                ace_core::tree::DirectivesFrom::hunt("a test"),
            )
            .await
            .expect("creates");
            tx.commit().await.expect("commits");
            root.id
        }
    };
    let state = |root: Uuid| async move {
        sqlx::query_as::<_, (String, bool, Vec<String>)>(
            "SELECT analysis_mode, alerted_at IS NOT NULL, tags FROM analysis.roots WHERE id = $1",
        )
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("the root")
    };
    let none = submit::Origin::default;

    let correlation = make("correlation", none()).await;
    assert_eq!(
        state(correlation).await,
        ("correlation".to_owned(), true, vec![])
    );
    let plain = make("analysis", none()).await;
    assert_eq!(state(plain).await, ("analysis".to_owned(), false, vec![]));
    let yara = make(
        "yara",
        submit::Origin {
            observables: vec![detected()],
            tags: vec![
                "intel.feed:feed".to_owned(),
                String::new(),
                "apt".to_owned(),
                "intel.feed:feed".to_owned(),
            ],
            ..none()
        },
    )
    .await;
    assert_eq!(
        state(yara).await,
        (
            "correlation".to_owned(),
            true,
            vec!["intel.feed:feed".to_owned(), "apt".to_owned()]
        ),
        "a submitted detection in a detectable mode makes an alert in correlation mode"
    );
    let event = make(
        "event",
        submit::Origin {
            observables: vec![detected()],
            ..none()
        },
    )
    .await;
    assert_eq!(
        state(event).await,
        ("event".to_owned(), false, vec![]),
        "a detection in a mode that isn't detectable makes no alert, as in ace3"
    );
}

/// ace3's API and hunter build a submission's observables through their types' classes and leave
/// out, with a warning, one a class refuses: so does a submission here, with the relationships to
/// it, and a value a class changes is stored changed.
#[tokio::test]
async fn a_submitted_value_its_type_refuses_is_left_out() {
    let records = crate::common::Records::default();
    let _logging = records.on_this_thread();
    let stack = stack().await;
    let submission: Submission = serde_json::from_value(json!({
        "description": "refusals",
        "observables": [
            {"type": "fqdn", "value": "GTS Root R1"},
            {"type": "hostname", "value": " HOST "},
        ],
    }))
    .expect("a submission");
    let mut related =
        ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "c2.example.com");
    let target = |kind, value: &str| ace_results::ObservableRef::new(kind, value);
    related.relationships = vec![
        ace_results::Relationship::new(
            ace_results::RelationshipKind::RelatedTo,
            target(ace_results::ObservableKind::Fqdn, "GTS Root R1"),
        ),
        ace_results::Relationship::new(
            ace_results::RelationshipKind::RelatedTo,
            target(ace_results::ObservableKind::Hostname, " HOST "),
        ),
    ];
    let origin = submit::Origin {
        observables: vec![
            related,
            ace_results::NewObservable::new(ace_results::ObservableKind::Ipv4, " 10.0.0.1"),
        ],
        ..submit::Origin::default()
    };
    let root = submit::prepare(&stack.orchestrator, &submission, &origin, &[]).expect("prepares");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root,
        &submission,
        &origin,
        &[],
        ace_core::tree::DirectivesFrom::hunt("a test"),
    )
    .await
    .expect("creates");
    tx.commit().await.expect("commits");

    let db = stack.test_db.db();
    let stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT type, value FROM analysis.observables WHERE root_id = $1 ORDER BY type, value",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let pair = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    assert_eq!(
        stored,
        [pair("fqdn", "c2.example.com"), pair("hostname", "HOST")]
    );
    let targets: Vec<(String, String)> = sqlx::query_as(
        "SELECT target_type, target_value FROM analysis.relationships WHERE root_id = $1",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(targets, [pair("hostname", "HOST")]);
    let warned = records
        .find("a submitted observable isn't added: not a valid fqdn")
        .expect("the refusal is logged");
    assert_eq!(warned.level, tracing::Level::WARN);
    assert_eq!(
        warned.fields.get("observable_value").map(String::as_str),
        Some("GTS Root R1")
    );
    assert_eq!(
        warned.fields.get("root").map(String::as_str),
        Some(root.id.to_string().as_str())
    );
    assert!(
        records
            .find("a submitted observable isn't added: not a valid ipv4 address")
            .is_some(),
        "ipv4 parses the value as given, which a space fails"
    );
}

/// A submission counts what it inserted into the root's `observables_added` (migration 0097): its
/// observables, an observable submitted twice once, the origin's observables, one of them also
/// submitted, and its file, before its start's pre rules read the count.
#[tokio::test]
async fn a_submission_counts_the_observables_it_adds() {
    let stack = stack().await;
    let submission: Submission = serde_json::from_value(json!({
        "description": "counted",
        "observables": [
            {"type": "fqdn", "value": "a.example.com"},
            {"type": "fqdn", "value": "b.example.com"},
            {"type": "fqdn", "value": "a.example.com", "tags": ["again"]},
        ],
    }))
    .expect("a submission");
    let origin = submit::Origin {
        observables: vec![
            ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "b.example.com"),
            ace_results::NewObservable::new(ace_results::ObservableKind::Fqdn, "c.example.com"),
        ],
        ..submit::Origin::default()
    };
    let spooled = vec![SubmittedFile {
        path: AlertPath::new("note.txt".to_owned()).expect("a path"),
        spooled: stack
            .bucket
            .store()
            .spool_bytes(b"counted")
            .await
            .expect("spools"),
    }];
    let root =
        submit::prepare(&stack.orchestrator, &submission, &origin, &spooled).expect("prepares");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root,
        &submission,
        &origin,
        &spooled,
        ace_core::tree::DirectivesFrom::hunt("a test"),
    )
    .await
    .expect("creates");
    tx.commit().await.expect("commits");
    let counted: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
        "SELECT observables_added, results_added,
                (SELECT count(*) FROM analysis.observables o WHERE o.root_id = r.id)
         FROM analysis.roots r WHERE id = $1",
    )
    .bind(root.id)
    .fetch_one(stack.test_db.db().pool())
    .await
    .expect("reads the counts");
    // a, b and c, and the file
    assert_eq!(counted, (Some(4), Some(0), 4));
}

/// Issue #152: `submit::create` batches observable, relationship, directive-source, file, and
/// detection writes through the set-based SQL functions (`analysis.upsert_observables`,
/// `analysis.add_relationships`, `analysis.record_directive_sources`, `analysis.add_files`) and a
/// single batched `INSERT INTO analysis.detections`, skipping empty optional writes and never
/// calling `analysis.add_result_additions`.
#[tokio::test(flavor = "current_thread")]
async fn a_multi_observable_and_file_submission_batches_sql_writes() {
    use std::collections::BTreeMap;

    use ace_results::{
        Detection, NewObservable, ObservableKind, ObservableRef, Relationship, RelationshipKind,
    };

    let stack = stack().await;
    let db = stack.test_db.db();

    let read_tree_fn_calls = || async {
        let mut conn = db.pool().acquire().await.expect("acquires");
        sqlx::query("SELECT pg_stat_clear_snapshot()")
            .execute(&mut *conn)
            .await
            .expect("clears snapshot");
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT funcname, calls FROM pg_stat_user_functions
             WHERE schemaname = 'analysis'
               AND funcname IN (
                   'upsert_observables',
                   'add_relationships',
                   'record_directive_sources',
                   'add_files',
                   'add_result_additions'
               )
             ORDER BY funcname",
        )
        .fetch_all(&mut *conn)
        .await
        .expect("reads pg_stat_user_functions");
        let mut counts = BTreeMap::from([
            ("add_files".to_owned(), 0),
            ("add_relationships".to_owned(), 0),
            ("add_result_additions".to_owned(), 0),
            ("record_directive_sources".to_owned(), 0),
            ("upsert_observables".to_owned(), 0),
        ]);
        for (name, calls) in rows {
            counts.insert(name, calls);
        }
        counts
    };

    let count_detection_inserts = |logs: &str| {
        logs.split("db.statement=\"")
            .skip(1)
            .filter_map(|part| part.split_once("\" rows_affected=").map(|(stmt, _)| stmt))
            .filter(|stmt| stmt.contains("INSERT INTO analysis.detections"))
            .count()
    };

    // 1. Rich submission: 8 submission observables, 4 origin observables (with relationships,
    //    directives, and 5 detections), and 3 files (two with file_yara_meta). All 15 items have
    //    distinct (kind, value) keys, so every batch SQL function runs once and detections insert
    //    in one statement.
    let sub_observables: Vec<Value> = (0..8)
        .map(|i| {
            json!({
                "type": "fqdn",
                "value": format!("sub-{i}.example.com"),
                "tags": [format!("sub-tag-{i}")],
                "directives": ["render"],
                "exclude_modules": ["yara_scanner_v3_4"],
            })
        })
        .collect();
    let submission: Submission = serde_json::from_value(json!({
        "description": "batched rich submission",
        "analysis_mode": "analysis",
        "observables": sub_observables,
        "file_yara_meta": {
            "attach.pdf": ["type=email.attachment", "source=mail"],
            "note.txt": ["source=text"],
        },
    }))
    .expect("a submission");

    let mut origin_observables = Vec::new();
    for i in 0..4 {
        let mut obs = NewObservable::new(ObservableKind::Ipv4, format!("192.0.2.{}", i + 10));
        obs.directives = vec!["crawl".to_owned(), "sandbox".to_owned()];
        obs.relationships = vec![Relationship::new(
            RelationshipKind::RelatedTo,
            ObservableRef::new(ObservableKind::Fqdn, format!("sub-{i}.example.com")),
        )];
        obs.detections.push(Detection {
            description: format!("det-{i}-a"),
            details: (i == 0).then(|| json!({"score": 9})),
            queue: (i == 0).then(|| "priority".to_owned()),
            signature_uuid: (i == 0).then(|| "11111111-1111-1111-1111-111111111111".to_owned()),
            signature_version: (i == 0).then(|| "v2".to_owned()),
            signature_family: (i == 0).then(|| "hunt".to_owned()),
        });
        if i == 1 {
            obs.detections.push(Detection {
                description: "det-1-b".to_owned(),
                details: None,
                queue: None,
                signature_uuid: None,
                signature_version: None,
                signature_family: None,
            });
        }
        origin_observables.push(obs);
    }
    let origin = submit::Origin {
        observables: origin_observables,
        ..submit::Origin::default()
    };

    let mut spooled = Vec::new();
    for (name, bytes) in [
        ("attach.pdf", b"pdf-bytes".as_slice()),
        ("note.txt", b"txt-bytes".as_slice()),
        ("raw.bin", b"bin-bytes".as_slice()),
    ] {
        spooled.push(SubmittedFile {
            path: AlertPath::new(name.to_owned()).expect("a path"),
            spooled: stack
                .bucket
                .store()
                .spool_bytes(bytes)
                .await
                .expect("spools"),
        });
    }

    let root =
        submit::prepare(&stack.orchestrator, &submission, &origin, &spooled).expect("prepares");
    sqlx::query("SELECT pg_stat_reset()")
        .execute(db.pool())
        .await
        .expect("resets stats");
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("SET LOCAL track_functions = 'all'")
        .execute(tx.conn())
        .await
        .expect("enables track_functions");
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(tx.conn())
        .await
        .expect("schedules stats flush");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root,
        &submission,
        &origin,
        &spooled,
        ace_core::tree::DirectivesFrom::hunt("batch hunt"),
    )
    .await
    .expect("creates");
    tx.commit().await.expect("commits");
    let log_text = logs.text();
    drop(logs);

    let rich_calls = read_tree_fn_calls().await;
    let expected_rich = BTreeMap::from([
        ("add_files".to_owned(), 1),
        ("add_relationships".to_owned(), 1),
        ("add_result_additions".to_owned(), 0),
        ("record_directive_sources".to_owned(), 1),
        ("upsert_observables".to_owned(), 1),
    ]);
    assert_eq!(
        rich_calls, expected_rich,
        "15 distinct submission items must call each tree-write function once, not per item"
    );
    assert_eq!(
        count_detection_inserts(&log_text),
        1,
        "5 detections across 4 observables must insert in one batched statement"
    );

    let counted: (Option<i64>, i64) = sqlx::query_as(
        "SELECT observables_added,
                (SELECT count(*) FROM analysis.observables o WHERE o.root_id = r.id)
         FROM analysis.roots r WHERE id = $1",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("reads counts");
    assert_eq!(counted, (Some(15), 15));

    let files: Vec<(String, Vec<String>, Option<String>)> = sqlx::query_as(
        "SELECT path, yara_meta, role FROM analysis.files WHERE root_id = $1 ORDER BY path",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads files");
    assert_eq!(
        files,
        [
            (
                "attach.pdf".to_owned(),
                vec!["type=email.attachment".to_owned(), "source=mail".to_owned()],
                Some("email.attachment".to_owned()),
            ),
            ("note.txt".to_owned(), vec!["source=text".to_owned()], None),
            ("raw.bin".to_owned(), vec![], None),
        ]
    );

    #[derive(Debug, PartialEq, sqlx::FromRow)]
    struct DetectionRow {
        value: String,
        description: String,
        result_id: Option<i64>,
        details: Option<Value>,
        queue: Option<String>,
        signature_uuid: Option<String>,
        signature_version: Option<String>,
        signature_family: Option<String>,
    }
    let detections: Vec<DetectionRow> = sqlx::query_as(
        "SELECT o.value, d.description, d.result_id, d.details, d.queue,
                d.signature_uuid, d.signature_version, d.signature_family
         FROM analysis.detections d
         JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
         WHERE d.root_id = $1
         ORDER BY d.id",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads detections");
    assert_eq!(
        detections,
        [
            DetectionRow {
                value: "192.0.2.10".to_owned(),
                description: "det-0-a".to_owned(),
                result_id: None,
                details: Some(json!({"score": 9})),
                queue: Some("priority".to_owned()),
                signature_uuid: Some("11111111-1111-1111-1111-111111111111".to_owned()),
                signature_version: Some("v2".to_owned()),
                signature_family: Some("hunt".to_owned()),
            },
            DetectionRow {
                value: "192.0.2.11".to_owned(),
                description: "det-1-a".to_owned(),
                result_id: None,
                details: None,
                queue: None,
                signature_uuid: None,
                signature_version: None,
                signature_family: None,
            },
            DetectionRow {
                value: "192.0.2.11".to_owned(),
                description: "det-1-b".to_owned(),
                result_id: None,
                details: None,
                queue: None,
                signature_uuid: None,
                signature_version: None,
                signature_family: None,
            },
            DetectionRow {
                value: "192.0.2.12".to_owned(),
                description: "det-2-a".to_owned(),
                result_id: None,
                details: None,
                queue: None,
                signature_uuid: None,
                signature_version: None,
                signature_family: None,
            },
            DetectionRow {
                value: "192.0.2.13".to_owned(),
                description: "det-3-a".to_owned(),
                result_id: None,
                details: None,
                queue: None,
                signature_uuid: None,
                signature_version: None,
                signature_family: None,
            },
        ]
    );

    // 2. Plain submission with 5 observables and no relationships, directives, files, or
    //    detections: only upsert_observables runs (once), optional functions and detection
    //    inserts are skipped.
    let plain_sub: Submission = serde_json::from_value(json!({
        "description": "plain batched submission",
        "analysis_mode": "analysis",
        "observables": [
            {"type": "fqdn", "value": "p1.example.com"},
            {"type": "fqdn", "value": "p2.example.com"},
            {"type": "fqdn", "value": "p3.example.com"},
            {"type": "fqdn", "value": "p4.example.com"},
            {"type": "fqdn", "value": "p5.example.com"},
        ],
    }))
    .expect("a plain submission");
    let plain_origin = submit::Origin::default();
    let plain_root =
        submit::prepare(&stack.orchestrator, &plain_sub, &plain_origin, &[]).expect("prepares");
    sqlx::query("SELECT pg_stat_reset()")
        .execute(db.pool())
        .await
        .expect("resets stats");
    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    sqlx::query("SET LOCAL track_functions = 'all'")
        .execute(tx.conn())
        .await
        .expect("enables track_functions");
    sqlx::query("SELECT pg_stat_force_next_flush()")
        .execute(tx.conn())
        .await
        .expect("schedules stats flush");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &plain_root,
        &plain_sub,
        &plain_origin,
        &[],
        ace_core::tree::DirectivesFrom::submission("api_key:1"),
    )
    .await
    .expect("creates");
    tx.commit().await.expect("commits");
    let plain_log_text = logs.text();
    drop(logs);

    let plain_calls = read_tree_fn_calls().await;
    let expected_plain = BTreeMap::from([
        ("add_files".to_owned(), 0),
        ("add_relationships".to_owned(), 0),
        ("add_result_additions".to_owned(), 0),
        ("record_directive_sources".to_owned(), 0),
        ("upsert_observables".to_owned(), 1),
    ]);
    assert_eq!(
        plain_calls, expected_plain,
        "plain submission must call only upsert_observables once"
    );
    assert_eq!(
        count_detection_inserts(&plain_log_text),
        0,
        "submission without detections must not insert into analysis.detections"
    );
}

/// Issue #152: duplicate `(kind, value)` observables across `submission.observables` and
/// `origin.observables` (and a file sha256 listed as an observable as well as submitted at two
/// distinct paths) chunk cleanly without Postgres ON CONFLICT duplicate-key errors, merging tags,
/// directives, relationships, detections, file rows, and exact `observables_added` counts.
#[tokio::test]
async fn a_submission_merges_duplicate_observables_and_duplicate_sha256_files() {
    use ace_results::{
        Detection, NewObservable, ObservableKind, ObservableRef, Relationship, RelationshipKind,
    };

    let stack = stack().await;
    let db = stack.test_db.db();
    let dup_bytes = b"duplicate payload";
    let dup_sha = Sha256(sha2::Sha256::digest(dup_bytes).into()).to_hex();
    let unique_bytes = b"unique payload";
    let unique_sha = Sha256(sha2::Sha256::digest(unique_bytes).into()).to_hex();

    let submission: Submission = serde_json::from_value(json!({
        "description": "duplicates across submission, origin, and files",
        "analysis_mode": "analysis",
        "observables": [
            {
                "type": "fqdn",
                "value": "shared.example.com",
                "time": "2026-05-01T10:00:00Z",
                "tags": ["from_sub"],
                "directives": ["render", "crawl"],
                "exclude_modules": ["yara_scanner_v3_4"],
            },
            {
                "type": "fqdn",
                "value": "sub-only.example.com",
                "directives": ["sandbox"],
            },
            {
                "type": "fqdn",
                "value": "shared.example.com",
                "tags": ["sub_again"],
                "directives": ["render"],
            },
            {
                "type": "file",
                "value": dup_sha,
                "tags": ["tagged_before_file"],
            },
        ],
        "file_yara_meta": {
            "first/copy.bin": ["type=email.attachment", "origin=mail"],
            "second/copy.bin": ["origin=archive"],
        },
    }))
    .expect("a submission");

    let mut orig_shared_1 = NewObservable::new(ObservableKind::Fqdn, "shared.example.com");
    orig_shared_1.tags = vec!["from_origin".to_owned()];
    orig_shared_1.directives = vec!["crawl".to_owned(), "sandbox".to_owned()];
    orig_shared_1.display_type = Some("domain".to_owned());
    orig_shared_1.limit_modules = vec!["rdap_analyzer".to_owned()];
    orig_shared_1.relationships = vec![Relationship::new(
        RelationshipKind::RelatedTo,
        ObservableRef::new(ObservableKind::Fqdn, "sub-only.example.com"),
    )];
    orig_shared_1.detections.push(Detection {
        description: "det-1".to_owned(),
        details: Some(json!({"pass": 1})),
        queue: None,
        signature_uuid: None,
        signature_version: None,
        signature_family: None,
    });

    let mut orig_shared_2 = NewObservable::new(ObservableKind::Fqdn, "shared.example.com");
    orig_shared_2.relationships = vec![
        Relationship::new(
            RelationshipKind::RelatedTo,
            ObservableRef::new(ObservableKind::Fqdn, "sub-only.example.com"),
        ),
        Relationship::new(
            RelationshipKind::RelatedTo,
            ObservableRef::new(ObservableKind::Fqdn, "origin-only.example.com"),
        ),
    ];
    orig_shared_2.detections.push(Detection {
        description: "det-2".to_owned(),
        details: None,
        queue: None,
        signature_uuid: None,
        signature_version: None,
        signature_family: None,
    });

    let mut orig_only = NewObservable::new(ObservableKind::Fqdn, "origin-only.example.com");
    orig_only.detections.push(Detection {
        description: "det-3".to_owned(),
        details: None,
        queue: None,
        signature_uuid: None,
        signature_version: None,
        signature_family: None,
    });

    let origin = submit::Origin {
        observables: vec![orig_shared_1, orig_shared_2, orig_only],
        ..submit::Origin::default()
    };

    let mut spooled = Vec::new();
    for (name, bytes) in [
        ("first/copy.bin", dup_bytes.as_slice()),
        ("second/copy.bin", dup_bytes.as_slice()),
        ("unique.txt", unique_bytes.as_slice()),
    ] {
        spooled.push(SubmittedFile {
            path: AlertPath::new(name.to_owned()).expect("a path"),
            spooled: stack
                .bucket
                .store()
                .spool_bytes(bytes)
                .await
                .expect("spools"),
        });
    }

    let root =
        submit::prepare(&stack.orchestrator, &submission, &origin, &spooled).expect("prepares");
    let mut tx = db.begin().await.expect("begins");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root,
        &submission,
        &origin,
        &spooled,
        ace_core::tree::DirectivesFrom::hunt("dup hunt"),
    )
    .await
    .expect("creates");
    tx.commit().await.expect("commits");

    let counted: (Option<i64>, Option<i64>, i64) = sqlx::query_as(
        "SELECT observables_added, results_added,
                (SELECT count(*) FROM analysis.observables o WHERE o.root_id = r.id)
         FROM analysis.roots r WHERE id = $1",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("reads counts");
    // shared.example.com, sub-only.example.com, origin-only.example.com, dup_sha, unique_sha
    assert_eq!(counted, (Some(5), Some(0), 5));

    #[derive(Debug, sqlx::FromRow)]
    struct SharedRow {
        id: i64,
        tags: Vec<String>,
        directives: Vec<String>,
        exclude_modules: Vec<String>,
        limit_modules: Vec<String>,
        display_type: Option<String>,
    }
    let shared: SharedRow = sqlx::query_as(
        "SELECT id, tags, directives, exclude_modules, limit_modules, display_type
         FROM analysis.observables
         WHERE root_id = $1 AND type = 'fqdn' AND value = 'shared.example.com'",
    )
    .bind(root.id)
    .fetch_one(db.pool())
    .await
    .expect("reads shared observable");
    assert_eq!(shared.tags, ["from_sub", "sub_again", "from_origin"]);
    assert_eq!(shared.directives, ["render", "crawl", "sandbox"]);
    assert_eq!(shared.exclude_modules, ["yara_scanner_v3_4"]);
    assert_eq!(shared.limit_modules, ["rdap_analyzer"]);
    assert_eq!(shared.display_type.as_deref(), Some("domain"));

    let sources: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT directive, source, added_by FROM analysis.directive_sources
         WHERE root_id = $1 AND observable_id = $2
         ORDER BY directive, source, added_by",
    )
    .bind(root.id)
    .bind(shared.id)
    .fetch_all(db.pool())
    .await
    .expect("reads directive sources");
    let src = |d: &str| (d.to_owned(), "hunt".to_owned(), "dup hunt".to_owned());
    assert_eq!(sources, [src("crawl"), src("render"), src("sandbox")]);

    let rels: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, target_type, target_value FROM analysis.relationships
         WHERE root_id = $1 AND observable_id = $2
         ORDER BY target_value",
    )
    .bind(root.id)
    .bind(shared.id)
    .fetch_all(db.pool())
    .await
    .expect("reads relationships");
    assert_eq!(
        rels,
        [
            (
                "related_to".to_owned(),
                "fqdn".to_owned(),
                "origin-only.example.com".to_owned(),
            ),
            (
                "related_to".to_owned(),
                "fqdn".to_owned(),
                "sub-only.example.com".to_owned(),
            ),
        ]
    );

    let detections: Vec<(String, String, Option<i64>, Option<Value>)> = sqlx::query_as(
        "SELECT o.value, d.description, d.result_id, d.details
         FROM analysis.detections d
         JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
         WHERE d.root_id = $1
         ORDER BY d.id",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads detections");
    assert_eq!(
        detections,
        [
            (
                "shared.example.com".to_owned(),
                "det-1".to_owned(),
                None,
                Some(json!({"pass": 1})),
            ),
            (
                "shared.example.com".to_owned(),
                "det-2".to_owned(),
                None,
                None
            ),
            (
                "origin-only.example.com".to_owned(),
                "det-3".to_owned(),
                None,
                None,
            ),
        ]
    );

    let dup_file_tags: Vec<String> = sqlx::query_scalar(
        "SELECT tags FROM analysis.observables
         WHERE root_id = $1 AND type = 'file' AND value = $2",
    )
    .bind(root.id)
    .bind(&dup_sha)
    .fetch_one(db.pool())
    .await
    .expect("reads file tags");
    assert_eq!(dup_file_tags, ["tagged_before_file"]);

    let files: Vec<(String, String, Vec<String>, Option<String>)> = sqlx::query_as(
        "SELECT o.value, f.path, f.yara_meta, f.role
         FROM analysis.files f
         JOIN analysis.observables o ON o.root_id = f.root_id AND o.id = f.observable_id
         WHERE f.root_id = $1
         ORDER BY f.path",
    )
    .bind(root.id)
    .fetch_all(db.pool())
    .await
    .expect("reads files");
    assert_eq!(
        files,
        [
            (
                dup_sha.clone(),
                "first/copy.bin".to_owned(),
                vec!["type=email.attachment".to_owned(), "origin=mail".to_owned(),],
                Some("email.attachment".to_owned()),
            ),
            (
                dup_sha,
                "second/copy.bin".to_owned(),
                vec!["origin=archive".to_owned()],
                None,
            ),
            (unique_sha, "unique.txt".to_owned(), vec![], None),
        ]
    );

    let holds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds
         WHERE pool = $1 AND holder_kind = 'root' AND holder_id = $2",
    )
    .bind(ALERT_FILES)
    .bind(root.id.to_string())
    .fetch_one(db.pool())
    .await
    .expect("counts holds");
    assert_eq!(holds, 2, "duplicate-sha256 files share one bucket hold");
}

/// Issue #154: `submit::create_in` batches `store.objects` lock/insert queries and `store.holds`
/// inserts through `Bucket::put_all_in` rather than looping over `Bucket::put_in` per distinct
/// file.
#[tokio::test(flavor = "current_thread")]
async fn a_multi_file_submission_batches_bucket_sql_writes() {
    let stack = stack().await;
    let db = stack.test_db.db();
    let run_id = Uuid::new_v4();

    let existing_a_bytes = format!("submit-batch-existing-a-{run_id}").into_bytes();
    let existing_b_bytes = format!("submit-batch-existing-b-{run_id}").into_bytes();
    let new_a_bytes = format!("submit-batch-new-a-{run_id}").into_bytes();
    let new_b_bytes = format!("submit-batch-new-b-{run_id}").into_bytes();

    // Seed two objects in both S3 and `store.objects` so the first submission is a mixed batch.
    let existing_a_sha = stack
        .bucket
        .put_bytes(ALERT_FILES, &existing_a_bytes, None)
        .await
        .expect("seeds existing_a")
        .object
        .sha256;
    let existing_b_sha = stack
        .bucket
        .put_bytes(ALERT_FILES, &existing_b_bytes, None)
        .await
        .expect("seeds existing_b")
        .object
        .sha256;

    let count_bucket_stmts = |logs: &str| {
        let mut locks = 0usize;
        let mut object_inserts = 0usize;
        let mut hold_inserts = 0usize;
        for part in logs.split("db.statement=\"").skip(1) {
            let Some((stmt, _)) = part.split_once("\" rows_affected=") else {
                continue;
            };
            let normalized = stmt.replace("\\n", " ");
            if normalized.contains("FROM store.objects") && normalized.contains("FOR KEY SHARE") {
                locks += 1;
            }
            if normalized.contains("INSERT INTO store.objects") {
                object_inserts += 1;
            }
            if normalized.contains("INSERT INTO store.holds") {
                hold_inserts += 1;
            }
        }
        (locks, object_inserts, hold_inserts)
    };

    async fn spool_files(bucket: &Bucket, entries: &[(&str, &[u8])]) -> Vec<SubmittedFile> {
        let mut files = Vec::with_capacity(entries.len());
        for (name, bytes) in entries {
            files.push(SubmittedFile {
                path: AlertPath::new((*name).to_owned()).expect("a path"),
                spooled: bucket.store().spool_bytes(bytes).await.expect("spools"),
            });
        }
        // Sort descending by sha256 so the caller order is the reverse of lock order.
        files.sort_by_key(|a| std::cmp::Reverse(a.spooled.sha256));
        files
    }

    // 1. Mixed batch: 2 already-present files, 2 brand-new files, and 1 duplicate sha256 at a
    //    second path. Expect 1 lock query, 1 batched object insert, and 1 batched hold insert.
    let mixed_files = spool_files(
        &stack.bucket,
        &[
            ("existing-a.bin", &existing_a_bytes),
            ("existing-b.bin", &existing_b_bytes),
            ("new-a.bin", &new_a_bytes),
            ("new-a-copy.bin", &new_a_bytes),
            ("new-b.bin", &new_b_bytes),
        ],
    )
    .await;
    let new_a_sha = Sha256(sha2::Sha256::digest(&new_a_bytes).into());
    let new_b_sha = Sha256(sha2::Sha256::digest(&new_b_bytes).into());

    let submission: Submission = serde_json::from_value(json!({
        "description": "mixed multi-file submission",
        "analysis_mode": "analysis",
    }))
    .expect("a submission");
    let origin = submit::Origin::default();
    let root1 =
        submit::prepare(&stack.orchestrator, &submission, &origin, &mixed_files).expect("prepares");

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root1,
        &submission,
        &origin,
        &mixed_files,
        ace_core::tree::DirectivesFrom::submission("api_key:1"),
    )
    .await
    .expect("creates mixed submission");
    tx.commit().await.expect("commits");
    let mixed_logs = logs.text();
    drop(logs);

    assert_eq!(
        count_bucket_stmts(&mixed_logs),
        (1, 1, 1),
        "mixed 4-distinct-file submission must batch store.objects locks, inserts, and holds"
    );

    let mut expected_shas = vec![
        existing_a_sha.to_hex(),
        existing_b_sha.to_hex(),
        new_a_sha.to_hex(),
        new_b_sha.to_hex(),
    ];
    expected_shas.sort();
    let held_shas: Vec<String> = sqlx::query_scalar(
        "SELECT sha256 FROM store.holds
         WHERE pool = $1 AND holder_kind = 'root' AND holder_id = $2
         ORDER BY sha256",
    )
    .bind(ALERT_FILES)
    .bind(root1.id.to_string())
    .fetch_all(db.pool())
    .await
    .expect("reads root1 holds");
    assert_eq!(held_shas, expected_shas);

    for sha in [existing_a_sha, existing_b_sha, new_a_sha, new_b_sha] {
        assert!(
            stack
                .bucket
                .store()
                .exists(ALERT_FILES, &sha)
                .await
                .expect("checks S3"),
            "{sha} must be present in S3"
        );
    }

    // 2. All-present batch: submitting the same 4 distinct files again (with a duplicate) locks in
    //    1 statement, skips `INSERT INTO store.objects` completely, and inserts holds in 1 statement.
    let present_files = spool_files(
        &stack.bucket,
        &[
            ("existing-a.bin", &existing_a_bytes),
            ("existing-b.bin", &existing_b_bytes),
            ("new-a.bin", &new_a_bytes),
            ("new-b.bin", &new_b_bytes),
            ("existing-b-copy.bin", &existing_b_bytes),
        ],
    )
    .await;
    let root2 = submit::prepare(&stack.orchestrator, &submission, &origin, &present_files)
        .expect("prepares");

    let logs = ace_testkit::LogCapture::this_thread();
    let mut tx = db.begin().await.expect("begins");
    submit::create(
        &mut tx,
        &stack.bucket,
        &stack.orchestrator,
        &root2,
        &submission,
        &origin,
        &present_files,
        ace_core::tree::DirectivesFrom::submission("api_key:1"),
    )
    .await
    .expect("creates all-present submission");
    tx.commit().await.expect("commits");
    let present_logs = logs.text();
    drop(logs);

    assert_eq!(
        count_bucket_stmts(&present_logs),
        (1, 0, 1),
        "all-present 4-distinct-file submission must lock once, skip object inserts, and hold once"
    );

    let held_shas2: Vec<String> = sqlx::query_scalar(
        "SELECT sha256 FROM store.holds
         WHERE pool = $1 AND holder_kind = 'root' AND holder_id = $2
         ORDER BY sha256",
    )
    .bind(ALERT_FILES)
    .bind(root2.id.to_string())
    .fetch_all(db.pool())
    .await
    .expect("reads root2 holds");
    assert_eq!(held_shas2, expected_shas);

    // Tidy the shared S3 bucket.
    for sha in [existing_a_sha, existing_b_sha, new_a_sha, new_b_sha] {
        stack
            .bucket
            .store()
            .delete(ALERT_FILES, &sha)
            .await
            .expect("deletes test object from S3");
    }
}
