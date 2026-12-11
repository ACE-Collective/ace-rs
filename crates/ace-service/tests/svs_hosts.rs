use crate::common::*;

/// test_alert_status.py's `test_an_alert_svs_never_touched`.
#[tokio::test]
async fn an_alert_svs_never_touched() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, _) = svs_alert(db, 1).await;
    assert_eq!(svs_view(db, root).await, None);
    assert!(
        service(db)
            .alert_svs_statuses(&admin(db).await, &[root])
            .await
            .expect("reads")
            .is_empty()
    );
    // a root that isn't an alert has no page
    let not_an_alert = NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &not_an_alert)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    assert!(matches!(
        service(db)
            .alert_svs_view(&admin(db).await, not_an_alert.id)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    // the alert's readers read it
    let reader = UserId(Uuid::from_u128(0xC2));
    exists(db, &Holder::User(reader)).await;
    assert!(matches!(
        service(db).alert_svs_view(&user(reader), root).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "alert:read"
    ));
}

/// test_alert_status.py's `test_a_test_alert_held_by_two_runs`.
#[tokio::test]
async fn a_test_alert_held_by_two_runs() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = svs_alert(db, 2).await;
    let (a, b) = (ids[0], ids[1]);
    let run = attribute_to_run(db, root, a, RunState::Started).await;
    let other = attribute_to_run(db, root, b, RunState::Closed).await;
    attribute(db, run.id, root, b, false).await;

    assert_eq!(
        svs_view(db, root).await,
        Some(AlertSvsView {
            status: SvsStatus::Test,
            runs: vec![
                run_ref(&run, RunState::Started),
                run_ref(&other, RunState::Closed)
            ],
            detections: BTreeMap::from([(a, vec![run.uuid]), (b, vec![run.uuid, other.uuid])]),
            mismatches: vec![],
        })
    );
    let statuses = service(db)
        .alert_svs_statuses(&admin(db).await, &[root])
        .await
        .expect("reads");
    assert_eq!(statuses[&root].status, SvsStatus::Test);
    assert_eq!(statuses[&root].runs, [run.uuid, other.uuid]);
}

/// test_alert_status.py's `test_a_partial_alert_names_only_what_holds`.
#[tokio::test]
async fn a_partial_alert_names_only_what_holds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = svs_alert(db, 2).await;
    let run = attribute_to_run(db, root, ids[0], RunState::Started).await;
    attribute(db, run.id, root, ids[1], true).await;

    let view = svs_view(db, root).await.expect("a view");
    assert_eq!(
        (view.status, view.runs, view.detections),
        (
            SvsStatus::Partial,
            vec![run_ref(&run, RunState::Started)],
            BTreeMap::from([(ids[0], vec![run.uuid])])
        )
    );
}

/// test_alert_status.py's `test_a_test_alert_by_context`.
#[tokio::test]
async fn a_test_alert_by_context() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = svs_alert(db, 1).await;
    attribute_to_run(db, root, ids[0], RunState::Started).await;
    sqlx::query("UPDATE svs.attributions SET confidence = $2 WHERE root_id = $1")
        .bind(root)
        .bind(AttributionConfidence::Context)
        .execute(db.pool())
        .await
        .expect("updates");
    assert_eq!(
        svs_view(db, root).await.expect("a view").status,
        SvsStatus::TestContext
    );
}

/// test_alert_status.py's `test_a_run_whose_test_left_the_catalog_has_no_name`.
#[tokio::test]
async fn a_run_whose_test_left_the_catalog_has_no_name() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = svs_alert(db, 1).await;
    let run = attribute_to_run(db, root, ids[0], RunState::Started).await;
    let gone: Uuid = "eeeeeeee-5555-4555-8555-555555555555"
        .parse()
        .expect("a uuid");
    sqlx::query("UPDATE svs.runs SET test_guid = $2 WHERE id = $1")
        .bind(run.id)
        .bind(gone)
        .execute(db.pool())
        .await
        .expect("updates");
    let view = svs_view(db, root).await.expect("a view");
    let [found] = view.runs.as_slice() else {
        panic!("one run: {view:?}");
    };
    assert_eq!((found.test_guid, found.test_name.as_deref()), (gone, None));
}

/// test_alert_status.py's `test_markers_that_disagree_name_their_run`.
#[tokio::test]
async fn markers_that_disagree_name_their_run() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (elsewhere, elsewhere_ids) = svs_alert(db, 1).await;
    let run = attribute_to_run(db, elsewhere, elsewhere_ids[0], RunState::Started).await;

    let (root, _) = svs_alert(db, 1).await;
    // a marker may be in any case in an alert; runs store it lower case
    let upper = run.marker.to_uppercase();
    mismatch_detection(db, root, &upper, "other host", None).await;
    let unknown = format!("svs-{}", "q".repeat(26));
    mismatch_detection(db, root, &unknown, "unknown", None).await;
    // a detection whose details can't be read is left out
    mismatch_detection(db, root, "", "", Some(json!("not json"))).await;

    let view = svs_view(db, root).await.expect("a view");
    assert_eq!(
        (view.status, view.runs, view.detections),
        (SvsStatus::Mismatch, vec![], BTreeMap::new())
    );
    assert_eq!(
        view.mismatches,
        [
            MarkerMismatch {
                marker: upper,
                result: "other host".to_owned(),
                run: Some(run_ref(&run, RunState::Started)),
            },
            MarkerMismatch {
                marker: unknown,
                result: "unknown".to_owned(),
                run: None,
            },
        ]
    );
    let statuses = service(db)
        .alert_svs_statuses(&admin(db).await, &[root, elsewhere])
        .await
        .expect("reads");
    assert_eq!(statuses[&root].status, SvsStatus::Mismatch);
    assert!(statuses[&root].runs.is_empty());
    assert_eq!(statuses[&elsewhere].status, SvsStatus::Test);
}

/// test_config.py's `test_unknown_svs_keys_are_rejected`: the overlay's `svs:` section refuses a key this
/// build doesn't have, as ace3's schema does. `samples` comes with batch 2, so it's unknown here too.
#[test]
fn unknown_svs_keys_are_rejected() {
    assert!(ace_sdk::Overlay::from_yaml("svs: {samples: {pool: svs_samples, nope: 1}}").is_err());
    assert!(ace_sdk::Overlay::from_yaml("svs: {nope: {}}").is_err());
    let overlay = ace_sdk::Overlay::from_yaml(
        "svs: {log_search_url: 'https://logs.example/?q=svs_run%3D{run_uuid}'}",
    )
    .expect("parses");
    assert_eq!(
        overlay.svs.log_search_url.as_deref(),
        Some("https://logs.example/?q=svs_run%3D{run_uuid}")
    );
    assert_eq!(
        ace_sdk::Overlay::from_yaml("")
            .expect("parses")
            .svs
            .log_search_url,
        None
    );
}

/// test_hosts.py's `test_match_target`, every case of its table, over its lab: a host that lists its
/// users, one that doesn't, and one without an fqdn.
#[tokio::test]
async fn match_target_finds_the_test_host() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    for fields in [
        host_fields("win10-01.corp.example", &["CORP\\svc_art"], Some("windows")),
        host_fields("ubuntu-01.corp.example", &[], Some("linux")),
        host_fields("mac-01", &[], None),
    ] {
        service
            .create_test_host(&actor, &fields)
            .await
            .expect("adds a host");
    }
    let mut conn = db.pool().acquire().await.expect("a connection");
    for (hostname, username, matched, reason) in [
        ("win10-01", Some("svc_art"), true, None),
        ("WIN10-01.CORP.EXAMPLE", Some("CORP\\SVC_ART"), true, None),
        (
            "win10-01",
            Some("administrator"),
            false,
            Some("administrator is not a user of test host win10-01"),
        ),
        (
            "win10-01",
            None,
            false,
            Some("lists its users and no user was given"),
        ),
        (
            "win10-01.prod.example",
            Some("svc_art"),
            false,
            Some("win10-01.prod.example is not test host win10-01.corp.example"),
        ),
        ("ubuntu-01", None, true, None),
        ("mac-01.anything.example", Some("anyone"), true, None),
        (
            "dc-01",
            Some("svc_art"),
            false,
            Some("dc-01 is not a test host"),
        ),
        (
            "not a host",
            Some("svc_art"),
            false,
            Some("is not a host name"),
        ),
    ] {
        let found = match_target(&mut conn, hostname, username)
            .await
            .expect("matches");
        assert_eq!(
            found.matched(),
            matched,
            "{hostname} {username:?}: {found:?}"
        );
        if let Some(reason) = reason {
            let given = found.reason.unwrap_or_default();
            assert!(given.contains(reason), "{hostname}: {given}");
        }
    }
}

/// test_hosts.py's `test_create_update_delete_are_audited`, by a key with no owner, ace3's config key: no
/// user, so the key is all that says who it was.
#[tokio::test]
async fn create_update_delete_are_audited() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let key_id = ApiKeyId(Uuid::from_u128(0x5A));
    exists(db, &Holder::ApiKey(key_id)).await;
    service
        .grant(
            &admin(db).await,
            &Holder::ApiKey(key_id),
            &pattern("svs", "admin"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    let key = key(key_id, None);
    let before = audit_rows(db).await.len();
    let host = service
        .create_test_host(&key, &host_fields("win10-01", &["a"], None))
        .await
        .expect("adds");
    service
        .update_test_host(
            &key,
            host.id,
            &host_fields("win10-01", &["b"], Some("windows")),
            ace_service::Precondition::None,
        )
        .await
        .expect("changes");
    service
        .delete_test_host(&key, host.id)
        .await
        .expect("removes");
    let rows = audit_rows(db).await.split_off(before);
    let key_json = json!({"kind": "api_key", "id": key_id.0, "name": "triage", "owner": null});
    assert_eq!(
        rows.iter()
            .map(|row| (row.action.as_str(), &row.actor))
            .collect::<Vec<_>>(),
        [
            ("create_test_host", &key_json),
            ("update_test_host", &key_json),
            ("delete_test_host", &key_json),
        ]
    );
    assert_eq!(
        rows[0].after.as_ref().expect("an after")["usernames"],
        json!(["a"])
    );
    assert_eq!(
        rows[1].before.as_ref().expect("a before")["usernames"],
        json!(["a"])
    );
    assert_eq!(
        rows[1].after.as_ref().expect("an after")["usernames"],
        json!(["b"])
    );
    assert_eq!(
        rows[2].before.as_ref().expect("a before")["hostname"],
        "win10-01"
    );
    assert_eq!(test_host_rows(db).await, []);
}

/// test_hosts.py's `test_stored_fields`.
#[tokio::test]
async fn stored_fields() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let fields = HostFields {
        ips: vec!["10.0.0.5".to_owned()],
        ..host_fields("win10-01.corp.example", &["CORP\\Alice"], None)
    };
    let host = service
        .create_test_host(&actor, &fields)
        .await
        .expect("adds");
    let row = service.test_host(&actor, host.id).await.expect("reads");
    assert_eq!(
        (row.hostname.as_str(), row.fqdn.as_deref()),
        ("win10-01", Some("win10-01.corp.example"))
    );
    assert_eq!(
        (row.usernames, row.ips),
        (vec!["alice".to_owned()], vec!["10.0.0.5".to_owned()])
    );
    assert_eq!(
        row.created_by.expect("who").id,
        Uuid::from_u128(0xAD).to_string()
    );
    assert_eq!(
        service
            .test_hosts(&actor)
            .await
            .expect("lists")
            .into_iter()
            .map(|host| host.hostname)
            .collect::<Vec<_>>(),
        ["win10-01"]
    );
    // reading needs svs:run_read
    let reader = UserId(Uuid::from_u128(0xC3));
    exists(db, &Holder::User(reader)).await;
    assert!(matches!(
        service.test_hosts(&user(reader)).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "svs:run_read"
    ));
}

/// test_hosts.py's `test_a_host_is_never_created_after_it_was_updated`: ace3 rounded a fraction up past
/// the server's updated_at. Here both are the transaction's time, and an update moves only updated_at.
#[tokio::test]
async fn a_host_is_never_created_after_it_was_updated() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let host: TestHost = service
        .create_test_host(&actor, &HostFields::new("win10-07"))
        .await
        .expect("adds");
    assert!(host.created_at <= host.updated_at);
    let changed = service
        .update_test_host(
            &actor,
            host.id,
            &host_fields("win10-07", &["a"], None),
            ace_service::Precondition::None,
        )
        .await
        .expect("changes");
    assert_eq!(changed.created_at, host.created_at);
    assert!(changed.updated_at > host.updated_at);
}

/// test_hosts.py's `test_a_short_name_is_one_host`.
#[tokio::test]
async fn a_short_name_is_one_host() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    service
        .create_test_host(&actor, &HostFields::new("win10-01.corp.example"))
        .await
        .expect("adds");
    assert!(matches!(
        service
            .create_test_host(&actor, &HostFields::new("WIN10-01.lab.example"))
            .await,
        Err(ServiceError::Conflict(why)) if why == "win10-01 is already a test host"
    ));
    let other = service
        .create_test_host(&actor, &HostFields::new("win10-02"))
        .await
        .expect("adds");
    assert!(matches!(
        service
            .update_test_host(
                &actor,
                other.id,
                &HostFields::new("win10-01"),
                ace_service::Precondition::None,
            )
            .await,
        Err(ServiceError::Conflict(_))
    ));
    // a field that can't be used is refused before anything is written
    assert!(matches!(
        service
            .create_test_host(&actor, &HostFields::new("not a host"))
            .await,
        Err(ServiceError::InvalidRequest(why)) if why == "'not a host' is not a host name"
    ));
}

/// test_hosts.py's `test_unknown_host`.
#[tokio::test]
async fn unknown_host() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    assert!(matches!(
        service
            .update_test_host(
                &actor,
                12345,
                &HostFields::new("x"),
                ace_service::Precondition::None,
            )
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service.delete_test_host(&actor, 12345).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service.test_host(&actor, 12345).await,
        Err(ServiceError::NotFound(_))
    ));
}

pub(crate) async fn create_test_host_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let fields = HostFields {
        ips: vec!["::1".to_owned(), "10.0.0.5".to_owned()],
        notes: Some("  lab 3  ".to_owned()),
        ..host_fields(
            "Audit-01.corp.example",
            &["CORP\\Bob", "alice"],
            Some("Windows"),
        )
    };
    let host = service(db)
        .create_test_host(&actor, &fields)
        .await
        .expect("adds");
    assert_eq!(host.notes.as_deref(), Some("lab 3"));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "create_test_host".to_owned(),
            target: ("svs_test_host".to_owned(), host.id.to_string()),
            before: None,
            after: Some(json!({
                "hostname": "audit-01",
                "fqdn": "audit-01.corp.example",
                "usernames": ["alice", "bob"],
                "ips": ["10.0.0.5", "::1"],
                "platform": "windows",
            })),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn update_test_host_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let host = service
        .create_test_host(&actor, &HostFields::new("audit-02"))
        .await
        .expect("adds");
    let fields = host_fields("audit-02", &["svc_art"], Some("linux"));
    service
        .update_test_host(&actor, host.id, &fields, ace_service::Precondition::None)
        .await
        .expect("changes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "update_test_host".to_owned(),
            target: ("svs_test_host".to_owned(), host.id.to_string()),
            before: Some(json!({
                "hostname": "audit-02", "fqdn": null, "usernames": [], "ips": [], "platform": null,
            })),
            after: Some(json!({
                "hostname": "audit-02", "fqdn": null, "usernames": ["svc_art"], "ips": [],
                "platform": "linux",
            })),
            details: json!({}),
        }
    );
    // the same fields again change nothing, and have no row
    let rows = audit_rows(db).await.len();
    service
        .update_test_host(&actor, host.id, &fields, ace_service::Precondition::None)
        .await
        .expect("changes nothing");
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn delete_test_host_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let host = service
        .create_test_host(&actor, &host_fields("audit-03", &["svc_art"], None))
        .await
        .expect("adds");
    service
        .delete_test_host(&actor, host.id)
        .await
        .expect("removes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_test_host".to_owned(),
            target: ("svs_test_host".to_owned(), host.id.to_string()),
            before: Some(json!({
                "hostname": "audit-03", "fqdn": null, "usernames": ["svc_art"], "ips": [],
                "platform": null,
            })),
            after: None,
            details: json!({}),
        }
    );
    row.action
}
