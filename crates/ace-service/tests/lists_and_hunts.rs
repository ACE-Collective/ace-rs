use crate::common::*;

pub(crate) async fn add_list_entry_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (_, version) = list_rows(db).await;
    let entry = NewListEntry {
        note: "<b>the partner's relay</b>".to_owned(),
        ..list_entry(MatchKind::Regex, r"^relay-\d+@partner\.example$")
    };
    let added = service
        .add_list_entry(&actor, TEST_LIST.name, &entry)
        .await
        .expect("adds");
    assert_eq!(added.list, TEST_LIST.name);
    assert_eq!(added.created_by.id, Uuid::from_u128(0xAD).to_string());
    assert_eq!(added.updated_by, added.created_by);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_list_entry".to_owned(),
            target: ("list_entry".to_owned(), added.id.to_string()),
            before: None,
            after: Some(json!({
                "list": "test_whitelist",
                "match": "regex",
                "value": r"^relay-\d+@partner\.example$",
                "ignore_case": true,
                "observable_type": null,
                "note": "<b>the partner's relay</b>",
                "expires_at": null,
            })),
            details: json!({}),
        }
    );
    assert_eq!(
        list_rows(db).await.1,
        version + 1,
        "the write raised the version"
    );

    // a refusal, an unknown list, or an entry the service won't take, has no row
    let rows = audit_rows(db).await.len();
    let reader = UserId(Uuid::from_u128(0xC1));
    exists(db, &Holder::User(reader)).await;
    assert!(matches!(
        service
            .add_list_entry(&user(reader), TEST_LIST.name, &list_entry(MatchKind::Exact, "x"))
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "list:write"
    ));
    assert!(matches!(
        service
            .add_list_entry(&actor, "no_such_list", &list_entry(MatchKind::Exact, "x"))
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .add_list_entry(&actor, TEST_LIST.name, &list_entry(MatchKind::Regex, "(unclosed"))
            .await,
        Err(ServiceError::InvalidRequest(why)) if why.starts_with("the pattern doesn't compile")
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn edit_list_entry_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let added = service
        .add_list_entry(
            &actor,
            TEST_LIST.name,
            &list_entry(MatchKind::Substring, "@old.example"),
        )
        .await
        .expect("adds");
    let key_id = ApiKeyId(Uuid::from_u128(0x1157));
    exists(db, &Holder::ApiKey(key_id)).await;
    grant(db, &Holder::ApiKey(key_id), "list", "write", Effect::Allow).await;
    let editor = key(key_id, None);
    let edited = service
        .edit_list_entry(
            &editor,
            TEST_LIST.name,
            added.id,
            &NewListEntry {
                ignore_case: false,
                note: "moved".to_owned(),
                ..list_entry(MatchKind::Exact, "relay@new.example")
            },
        )
        .await
        .expect("edits");
    assert_eq!(edited.created_by, added.created_by);
    assert_eq!(edited.updated_by.kind, "api_key");
    let row = last_audit(db).await;
    assert_eq!(row.action, "edit_list_entry");
    assert_eq!(row.actor["kind"], "api_key");
    assert_eq!(row.actor["id"], key_id.0.to_string());
    assert_eq!(row.target, ("list_entry".to_owned(), added.id.to_string()));
    assert_eq!(
        (row.before, row.after),
        (
            Some(json!({
                "list": "test_whitelist", "match": "substring", "value": "@old.example",
                "ignore_case": true, "observable_type": null, "note": "", "expires_at": null,
            })),
            Some(json!({
                "list": "test_whitelist", "match": "exact", "value": "relay@new.example",
                "ignore_case": false, "observable_type": null, "note": "moved", "expires_at": null,
            })),
        )
    );

    // the same again changes nothing and has no row; another list's entry isn't this list's
    let rows = audit_rows(db).await.len();
    let (_, version) = list_rows(db).await;
    service
        .edit_list_entry(
            &editor,
            TEST_LIST.name,
            added.id,
            &NewListEntry {
                ignore_case: false,
                note: "moved".to_owned(),
                ..list_entry(MatchKind::Exact, "relay@new.example")
            },
        )
        .await
        .expect("changes nothing");
    assert!(matches!(
        service
            .edit_list_entry(
                &actor,
                TYPED_LIST.name,
                added.id,
                &list_entry(MatchKind::Exact, "x")
            )
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    assert_eq!(
        list_rows(db).await.1,
        version,
        "an edit that changed nothing wrote nothing"
    );
    row.action
}

pub(crate) async fn delete_list_entry_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let added = service
        .add_list_entry(
            &actor,
            TEST_LIST.name,
            &list_entry(MatchKind::Substring, "doomed"),
        )
        .await
        .expect("adds");
    service
        .delete_list_entry(&actor, TEST_LIST.name, added.id)
        .await
        .expect("deletes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_list_entry".to_owned(),
            target: ("list_entry".to_owned(), added.id.to_string()),
            before: Some(json!({
                "list": "test_whitelist",
                "match": "substring",
                "value": "doomed",
                "ignore_case": true,
                "observable_type": null,
                "note": "",
                "expires_at": null,
                "created_by": boss_json(),
                "created_at": row.before.as_ref().expect("a before")["created_at"],
            })),
            after: None,
            details: json!({}),
        }
    );
    assert!(matches!(
        service
            .delete_list_entry(&actor, TEST_LIST.name, added.id)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    row.action
}

/// A detection's entry as its audit row records it.
fn detection_entry(value: &str, expires_at: &Value, note: &str) -> Value {
    json!({
        "list": "observable_detection",
        "match": "exact",
        "value": value,
        "ignore_case": false,
        "observable_type": "fqdn",
        "note": note,
        "expires_at": expires_at,
    })
}

pub(crate) async fn create_detection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (_, version) = list_rows(db).await;
    let created = service
        .create_detection(&actor, &new_detection("fqdn", "audited.example"))
        .await
        .expect("adds");
    let row = last_audit(db).await;
    let expires = row.after.as_ref().expect("an after")["expires_at"].clone();
    assert!(
        expires.is_string(),
        "fqdn has ace3's default lifetime: {expires}"
    );
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "create_detection".to_owned(),
            target: ("list_entry".to_owned(), created.id.to_string()),
            before: None,
            after: Some(detection_entry(
                "audited.example",
                &expires,
                "manually added by alice"
            )),
            details: json!({}),
        }
    );
    assert_eq!(
        list_rows(db).await.1,
        version + 1,
        "the write raised the version"
    );

    // a refusal, a duplicate or a value that isn't one has no row
    let rows = audit_rows(db).await.len();
    let reader = UserId(Uuid::from_u128(0xD1));
    grant(
        db,
        &Holder::User(reader),
        "detection",
        "read",
        Effect::Allow,
    )
    .await;
    let rows = rows + 1;
    assert!(matches!(
        service
            .create_detection(&user(reader), &new_detection("fqdn", "x.example"))
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "detection:write"
    ));
    assert!(matches!(
        service
            .create_detection(&actor, &new_detection("fqdn", "audited.example"))
            .await,
        Err(ServiceError::Conflict(_))
    ));
    assert!(matches!(
        service
            .create_detection(&actor, &new_detection("file", "not a hash"))
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn delete_detection_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let created = service
        .create_detection(
            &actor,
            &NewDetection {
                expires: DetectionExpiry::Never,
                context: Some("<b>doomed</b>".to_owned()),
                ..new_detection("fqdn", "doomed.example")
            },
        )
        .await
        .expect("adds");
    let removed = service
        .delete_detection(&actor, created.id)
        .await
        .expect("deletes");
    assert_eq!(removed.value, "doomed.example");
    let row = last_audit(db).await;
    let mut before = detection_entry("doomed.example", &Value::Null, "<b>doomed</b>");
    before["created_by"] = boss_json();
    before["created_at"] = row.before.as_ref().expect("a before")["created_at"].clone();
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_detection".to_owned(),
            target: ("list_entry".to_owned(), created.id.to_string()),
            before: Some(before),
            after: None,
            details: json!({}),
        }
    );
    assert!(matches!(
        service.delete_detection(&actor, created.id).await,
        Err(ServiceError::NotFound(why)) if why == format!("no detection {}", created.id)
    ));
    row.action
}

pub(crate) async fn set_detection_expiration_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let created = service
        .create_detection(&actor, &new_detection("fqdn", "expiring.example"))
        .await
        .expect("adds");
    let edited = service
        .set_detection_expiration(&actor, created.id, None)
        .await
        .expect("sets it");
    assert_eq!(edited.expires_at, None);
    let row = last_audit(db).await;
    assert_eq!(row.action, "set_detection_expiration");
    assert_eq!(
        row.target,
        ("list_entry".to_owned(), created.id.to_string())
    );
    let note = "manually added by alice";
    assert_eq!(
        (row.before.clone(), row.after.clone()),
        (
            Some(detection_entry(
                "expiring.example",
                &row.before.as_ref().expect("a before")["expires_at"],
                note
            )),
            Some(detection_entry("expiring.example", &Value::Null, note)),
        )
    );

    // the same again has no row; a past expiry and a missing detection are refused
    let rows = audit_rows(db).await.len();
    service
        .set_detection_expiration(&actor, created.id, None)
        .await
        .expect("changes nothing");
    assert!(matches!(
        service
            .set_detection_expiration(
                &actor,
                created.id,
                Some(chrono::Utc::now() - chrono::Duration::days(1))
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .set_detection_expiration(&actor, i64::MAX, None)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// PLAN.md 7.6: the detection router's listing, as ace3's: search, type and status filters, ordered by
/// type, value and id, paged and clamped, each with its comments; its types; ace3's default lifetimes;
/// and a detection is an `observable_detection` list entry the list's readers see.
#[tokio::test]
async fn detections_list_search_and_page_as_ace3_s_do() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let sha = "AB".repeat(32);
    for (kind, value) in [
        ("fqdn", "evil.example.ru"),
        ("fqdn", "100%_off.example"),
        ("fqdn", "EVIL.example.com"),
        ("ipv4", "192.0.2.1"),
        ("file", sha.as_str()),
        ("sha256", "cafe"),
    ] {
        service
            .create_detection(&actor, &new_detection(kind, value))
            .await
            .unwrap_or_else(|e| panic!("{kind} {value}: {e}"));
    }
    let expired = service
        .create_detection(&actor, &new_detection("fqdn", "expired.example"))
        .await
        .expect("adds");
    sqlx::query("UPDATE lists.entries SET expires_at = now() - interval '1 day' WHERE id = $1")
        .bind(expired.id)
        .execute(db.pool())
        .await
        .expect("expires it");
    service
        .add_observable_comment(&actor, "ipv4", "192.0.2.1", "seen at the edge")
        .await
        .expect("comments");

    let page = |filter: DetectionFilter| {
        let service = &service;
        let actor = &actor;
        async move { service.detections(actor, &filter).await.expect("lists") }
    };
    let values = |page: &DetectionPage| -> Vec<String> {
        page.items
            .iter()
            .map(|d| format!("{}:{}", d.observable_type, d.value))
            .collect()
    };
    let all = page(DetectionFilter::default()).await;
    assert_eq!(
        values(&all),
        [
            format!("file:{}", sha.to_ascii_lowercase()),
            "fqdn:100%_off.example".to_owned(),
            "fqdn:EVIL.example.com".to_owned(),
            "fqdn:evil.example.ru".to_owned(),
            "ipv4:192.0.2.1".to_owned(),
            "sha256:cafe".to_owned(),
        ],
        "ordered by type and value, a file's sha256 lowercased"
    );
    assert_eq!(all.total, 6, "the expired one isn't active");
    let ipv4 = all
        .items
        .iter()
        .find(|d| d.observable_type == "ipv4")
        .expect("the ip");
    assert_eq!(ipv4.comments.len(), 1);
    assert_eq!(ipv4.comments[0].comment, "seen at the edge");
    let file = all
        .items
        .iter()
        .find(|d| d.observable_type == "file")
        .expect("the file");
    assert!(
        file.expires_at.is_some(),
        "ace3 lists only sha256 and md5 as never expiring"
    );
    let hash = all
        .items
        .iter()
        .find(|d| d.observable_type == "sha256")
        .expect("the hash");
    assert_eq!(hash.expires_at, None, "a sha256 never expires by default");
    let fqdn = all
        .items
        .iter()
        .find(|d| d.value == "evil.example.ru")
        .expect("the fqdn");
    // the expiry is 90 days from the transaction's now(), which created_at's default is too
    assert_eq!(
        fqdn.expires_at.expect("an expiry") - fqdn.created_at,
        chrono::Duration::days(90)
    );

    let search = |text: &str| DetectionFilter {
        search: Some(text.to_owned()),
        ..DetectionFilter::default()
    };
    assert_eq!(
        values(&page(search("evil")).await),
        ["fqdn:EVIL.example.com", "fqdn:evil.example.ru"],
        "a substring, ignoring case"
    );
    assert_eq!(
        values(&page(search("*.ru")).await),
        ["fqdn:evil.example.ru"]
    );
    assert_eq!(
        values(&page(search("evil.*")).await).len(),
        2,
        "anchored at the start"
    );
    assert_eq!(values(&page(search("*.ru*x")).await).len(), 0);
    assert_eq!(
        values(&page(search("100%_")).await),
        ["fqdn:100%_off.example"]
    );
    assert_eq!(values(&page(search("0%")).await).len(), 1, "% is itself");
    assert_eq!(values(&page(search("_")).await).len(), 1, "_ is itself");
    let typed = page(DetectionFilter {
        observable_type: Some("ipv4".to_owned()),
        ..DetectionFilter::default()
    })
    .await;
    assert_eq!(values(&typed), ["ipv4:192.0.2.1"]);
    let gone = page(DetectionFilter {
        status: DetectionStatus::Expired,
        ..DetectionFilter::default()
    })
    .await;
    assert_eq!(values(&gone), ["fqdn:expired.example"]);
    assert!(gone.items[0].expired);
    assert_eq!(
        page(DetectionFilter {
            status: DetectionStatus::All,
            ..DetectionFilter::default()
        })
        .await
        .total,
        7
    );

    // a page past the last is the last; a page size ace3 doesn't offer is 50
    let paged = page(DetectionFilter {
        page: 99,
        page_size: 25,
        ..DetectionFilter::default()
    })
    .await;
    assert_eq!(
        (paged.page, paged.total_pages, paged.items.len()),
        (1, 1, 6)
    );
    assert_eq!(paged.first_index(), 1);
    assert_eq!(paged.last_index(), 6);
    assert!(!paged.has_next() && !paged.has_prev());
    assert_eq!(
        page(DetectionFilter {
            page_size: 7,
            ..DetectionFilter::default()
        })
        .await
        .page_size,
        50
    );
    let empty = page(search("nothing matches this")).await;
    assert_eq!((empty.total, empty.page, empty.first_index()), (0, 1, 0));

    let types = service.detection_types(&actor).await.expect("types");
    assert_eq!(types.present, ["file", "fqdn", "ipv4", "sha256"]);
    assert!(types.all.contains(&"fqdn".to_owned()) && types.all.len() > types.present.len());

    // each is an exact, case-sensitive entry of the list the module reads, with its context as its note
    let list = service
        .list(&actor, ace_service::DETECTION_LIST)
        .await
        .expect("the list");
    let entry = list
        .entries
        .iter()
        .find(|e| e.value == "evil.example.ru")
        .expect("the entry");
    assert_eq!(
        (
            entry.kind,
            entry.ignore_case,
            entry.observable_type.as_deref(),
            entry.note.as_str()
        ),
        (
            MatchKind::Exact,
            false,
            Some("fqdn"),
            "manually added by alice"
        )
    );

    // reading needs detection:read, and a binary whose modules don't read the list has none
    let outsider = user(UserId(Uuid::from_u128(0xD2)));
    assert!(matches!(
        service.detections(&outsider, &DetectionFilter::default()).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "detection:read"
    ));
    let bare = Service::new(
        db.clone(),
        Orchestrator::new(Catalog::new(vec![]), Modes::ace3()),
    );
    assert!(matches!(
        bare.detections(&actor, &DetectionFilter::default()).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        bare.create_detection(&actor, &new_detection("fqdn", "x.example"))
            .await,
        Err(ServiceError::NotFound(_))
    ));
}

/// What the service refuses, so a module never gets a list it can't compile: each entry's own checks,
/// a duplicate, a typed list's type, an expiry that passed, and the whole list's count and patterns.
#[tokio::test]
async fn a_list_takes_only_entries_a_module_can_compile() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let add = |list: &'static str, entry: NewListEntry| {
        let service = service.clone();
        let actor = actor.clone();
        async move { service.add_list_entry(&actor, list, &entry).await }
    };
    let invalid = |result: Result<ListEntry, ServiceError>| match result {
        Err(ServiceError::InvalidRequest(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    };

    add(
        TEST_LIST.name,
        list_entry(MatchKind::Substring, "@partner.example"),
    )
    .await
    .expect("adds");
    assert!(matches!(
        add(
            TEST_LIST.name,
            list_entry(MatchKind::Substring, "@partner.example")
        )
        .await,
        Err(ServiceError::Conflict(_))
    ));
    // the same value matched another way, or with case, is another entry
    add(
        TEST_LIST.name,
        NewListEntry {
            ignore_case: false,
            ..list_entry(MatchKind::Substring, "@partner.example")
        },
    )
    .await
    .expect("adds");
    assert_eq!(
        invalid(add(TEST_LIST.name, list_entry(MatchKind::Regex, r"\w{100}")).await),
        "the pattern compiles to more than 1048576 bytes; make it simpler, such as with fewer repetitions or narrower classes"
    );
    assert!(
        invalid(add(TEST_LIST.name, list_entry(MatchKind::Regex, r"(?=x)")).await)
            .starts_with("the pattern doesn't compile")
    );
    assert_eq!(
        invalid(add(TEST_LIST.name, list_entry(MatchKind::Exact, "")).await),
        "an entry's value can't be empty"
    );
    assert_eq!(
        invalid(
            add(
                TEST_LIST.name,
                NewListEntry {
                    observable_type: Some("ipv4".to_owned()),
                    ..list_entry(MatchKind::Exact, "192.0.2.1")
                }
            )
            .await
        ),
        "list test_whitelist doesn't take an observable type"
    );
    assert_eq!(
        invalid(add(TYPED_LIST.name, list_entry(MatchKind::Exact, "192.0.2.1")).await),
        "an entry on list test_typed_list has to name an observable type"
    );
    assert_eq!(
        invalid(
            add(
                TYPED_LIST.name,
                NewListEntry {
                    observable_type: Some("no_such_type".to_owned()),
                    ..list_entry(MatchKind::Exact, "192.0.2.1")
                }
            )
            .await
        ),
        "no observable type \"no_such_type\""
    );
    let typed = add(
        TYPED_LIST.name,
        NewListEntry {
            observable_type: Some("ipv4".to_owned()),
            ..list_entry(MatchKind::Exact, "192.0.2.1")
        },
    )
    .await
    .expect("adds");
    assert_eq!(typed.observable_type.as_deref(), Some("ipv4"));
    assert_eq!(
        invalid(
            add(
                TEST_LIST.name,
                NewListEntry {
                    expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
                    ..list_entry(MatchKind::Exact, "late")
                }
            )
            .await
        ),
        "an entry's expiry has to be in the future"
    );

    // each \w{10} compiles alone, and twenty of them together pass the list's limit
    for i in 0..16 {
        add(
            TEST_LIST.name,
            list_entry(MatchKind::Regex, &format!(r"\w{{10}}{i}")),
        )
        .await
        .expect("adds a pattern");
    }
    assert_eq!(
        invalid(add(TEST_LIST.name, list_entry(MatchKind::Regex, r"\w{10}z")).await),
        "the list's patterns would compile to more than 8388608 bytes together; remove or simplify some"
    );

    // a list holds at most MAX_ENTRIES, counted as committed
    let room = MAX_ENTRIES as i64
        - sqlx::query_scalar::<_, i64>("SELECT count(*) FROM lists.entries WHERE list = $1")
            .bind(TEST_LIST.name)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    sqlx::query(
        "INSERT INTO lists.entries (list, match, value, ignore_case, created_by, updated_by)
         SELECT $1, 'exact', 'filler-' || n, true, $2::jsonb, $2::jsonb FROM generate_series(1, $3) n",
    )
    .bind(TEST_LIST.name)
    .bind(boss_json())
    .bind(room)
    .execute(db.pool())
    .await
    .expect("fills the list");
    assert_eq!(
        invalid(add(TEST_LIST.name, list_entry(MatchKind::Exact, "one more")).await),
        "list test_whitelist holds at most 1000 entries"
    );

    // the list reads back in order, and the lists count their entries
    let summaries = service.lists(&actor).await.expect("lists");
    let names: Vec<(&str, i64)> = summaries.iter().map(|s| (s.spec.name, s.entries)).collect();
    assert_eq!(
        names,
        [
            ("observable_detection", 0),
            ("test_typed_list", 1),
            ("test_whitelist", 1000)
        ]
    );
    let list = service.list(&actor, TEST_LIST.name).await.expect("reads");
    assert_eq!(list.entries.len(), 1000);
    assert_eq!(list.entries[0].value, "@partner.example");
    assert!(list.entries.windows(2).all(|w| w[0].id < w[1].id));
    assert!(matches!(
        service.list(&actor, "no_such_list").await,
        Err(ServiceError::NotFound(_))
    ));
    let nobody = UserId(Uuid::from_u128(0xC2));
    exists(db, &Holder::User(nobody)).await;
    assert!(matches!(
        service.lists(&user(nobody)).await,
        Err(ServiceError::PermissionDenied { ref permission, .. }) if permission.to_string() == "list:read"
    ));
}

fn hunter_json() -> Value {
    json!({"kind": "internal", "id": "hunter"})
}

pub(crate) async fn sync_hunts_records_its_row(db: &Db) -> String {
    let service = service(db);
    let failed = LoadedHuntRow {
        name: None,
        uuid: None,
        enabled: None,
        frequency: None,
        error: Some("ValueError: nope".to_owned()),
        ..loaded_hunt("b.yaml")
    };
    service
        .sync_hunts(
            &hunter(),
            "splunk",
            &[failed.clone(), loaded_hunt("a.yaml")],
        )
        .await
        .expect("records");
    let row = last_audit(db).await;
    let hunt = json!({"type": "splunk", "path": "a.yaml", "name": "hunt", "uuid": "00000000-0000-0000-0000-00000000a001",
                      "enabled": true, "frequency": "00:10:00", "error": null});
    let bad = json!({"type": "splunk", "path": "b.yaml", "name": null, "uuid": null, "enabled": null,
                     "frequency": null, "error": "ValueError: nope"});
    assert_eq!(
        row,
        AuditRow {
            actor: hunter_json(),
            action: "sync_hunts".to_owned(),
            target: ("hunt_type".to_owned(), "splunk".to_owned()),
            before: Some(json!({"hunts": []})),
            after: Some(json!({"hunts": [hunt, bad]})),
            details: json!({}),
        }
    );
    // the same hunts again change nothing, so no row
    let rows = audit_rows(db).await.len();
    service
        .sync_hunts(&hunter(), "splunk", &[loaded_hunt("a.yaml"), failed])
        .await
        .expect("records");
    assert_eq!(audit_rows(db).await.len(), rows);
    let listed = service.hunts(&admin(db).await).await.expect("lists");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].state, None, "it hasn't run");
    row.action
}

pub(crate) async fn record_hunt_run_records_its_row(db: &Db) -> String {
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let recorded = service
        .record_hunt_run(
            &hunter(),
            &bucket,
            &hunt_run(HuntState::default(), vec![hunt_submission()]),
        )
        .await
        .expect("records");
    assert_eq!(recorded.roots.len(), 1);
    let root = recorded.roots[0];
    let row = last_audit(db).await;
    let after = json!({
        "last_executed_time": "2026-11-01T12:00:00Z",
        "last_end_time": "2026-11-01T12:00:00Z",
        "last_alert_time": "2026-11-01T12:00:00Z",
        "last_alert_times": {},
    });
    assert_eq!(
        row,
        AuditRow {
            actor: hunter_json(),
            action: "record_hunt_run".to_owned(),
            target: ("hunt".to_owned(), "splunk/hunt".to_owned()),
            before: Some(
                json!({"last_executed_time": null, "last_end_time": null, "last_alert_time": null, "last_alert_times": {}})
            ),
            after: Some(after),
            details: json!({
                "window_start": "2026-11-01T11:50:00Z",
                "window_end": "2026-11-01T12:00:00Z",
                "roots": [root],
                "suppressed": 0,
                "duplicates": 0,
            }),
        }
    );
    row.action
}

pub(crate) async fn submit_hunt_records_its_row(db: &Db) -> String {
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let hit = hunt_submission();
    let root = service
        .submit_hunt(&hunter(), &bucket, "splunk", "hunt", &hit)
        .await
        .expect("submits");
    let row = last_audit(db).await;
    assert_eq!(row.actor, hunter_json());
    assert_eq!(row.action, "submit_hunt");
    assert_eq!(row.target, ("root".to_owned(), root.to_string()));
    row.action
}

/// A file mapping's files go with their root, as ace3's `add_file_observable` puts them in its root:
/// each file in the alert at its name, its `file` observable (by sha256) with the mapping's
/// directives, tags and display type. A second file at a name the root has keeps the first, and a
/// name that isn't a path in an alert is left out, the root still made.
#[tokio::test]
async fn a_hunt_s_files_go_with_its_root() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let file = |name: &str, content: &[u8]| ace_service::HuntFile {
        name: name.to_owned(),
        content: content.to_vec(),
        directives: vec!["extract_iocs".to_owned()],
        tags: vec!["from_hunt".to_owned()],
        display_type: Some("Scheduled Task".to_owned()),
    };
    let mut hit = hunt_submission();
    hit.files = vec![
        file("scheduled_task.xml", b"<Task/>"),
        file("scheduled_task.xml", b"another"),
        file("../escape.xml", b"never"),
    ];
    let recorded = service
        .record_hunt_run(
            &hunter(),
            &bucket,
            &hunt_run(HuntState::default(), vec![hit]),
        )
        .await
        .expect("records");
    let root = recorded.roots[0];
    let sha = hex::encode(Sha256::digest(b"<Task/>"));
    let files: Vec<(String, String)> = sqlx::query_as(
        "SELECT f.path, o.value FROM analysis.files f
         JOIN analysis.observables o ON o.root_id = f.root_id AND o.id = f.observable_id
         WHERE f.root_id = $1",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("the files");
    assert_eq!(files, [("scheduled_task.xml".to_owned(), sha.clone())]);
    let (tags, display_type): (Vec<String>, Option<String>) = sqlx::query_as(
        "SELECT tags, display_type FROM analysis.observables
         WHERE root_id = $1 AND type = 'file' AND value = $2",
    )
    .bind(root)
    .bind(&sha)
    .fetch_one(db.pool())
    .await
    .expect("the file's observable");
    assert_eq!(
        (tags, display_type.as_deref()),
        (vec!["from_hunt".to_owned()], Some("Scheduled Task"))
    );
    let directives: Vec<(String, String)> = sqlx::query_as(
        "SELECT d.directive, d.added_by FROM analysis.directive_sources d
         JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
         WHERE d.root_id = $1 AND o.type = 'file'",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("the file's directives");
    assert_eq!(
        directives,
        [("extract_iocs".to_owned(), "splunk/hunt".to_owned())]
    );
}

/// A hunt run by hand (`ace hunt execute --submit-alerts-local`) makes its root an alert as a
/// scheduled run's is, its directives stamped as the hunt's, and leaves the hunt's state, its dedup
/// keys and its suppression rows as they were, as ace3's hand run leaves its persistence. Only an
/// actor with `alert:create` submits one.
#[tokio::test]
async fn a_hunt_run_by_hand_submits_and_keeps_no_state() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let mut hit = hunt_submission();
    hit.origin.observables[0].directives = vec!["sandbox".to_owned()];
    let before = service
        .hunt_state(&hunter(), "splunk", "hunt")
        .await
        .expect("reads");
    let actor = hunter();
    let submit = || service.submit_hunt(&actor, &bucket, "splunk", "hunt", &hit);
    let first = submit().await.expect("submits");
    // a dedup key keeps nothing out of a hand run, so the same hit submits again
    let second = submit().await.expect("submits again");
    assert_ne!(first, second);
    let (alerted, origin): (Option<chrono::DateTime<chrono::Utc>>, Option<Value>) =
        sqlx::query_as("SELECT alerted_at, origin FROM analysis.roots WHERE id = $1")
            .bind(first)
            .fetch_one(db.pool())
            .await
            .expect("the root");
    assert!(alerted.is_some(), "the hunt's detection makes it an alert");
    assert_eq!(
        origin,
        Some(json!({"alert_type": "hunter - splunk", "queue": "default"}))
    );
    let stamped: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT directive, source, added_by FROM analysis.directive_sources WHERE root_id = $1",
    )
    .bind(first)
    .fetch_all(db.pool())
    .await
    .expect("the directives' sources");
    assert_eq!(
        stamped,
        [(
            "sandbox".to_owned(),
            "hunt".to_owned(),
            "splunk/hunt".to_owned()
        )]
    );
    assert_eq!(
        service
            .hunt_state(&hunter(), "splunk", "hunt")
            .await
            .expect("reads"),
        before
    );
    let kept: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM hunts.state), (SELECT count(*) FROM hunts.dedup_keys),
                (SELECT count(*) FROM hunts.suppressions), (SELECT count(*) FROM hunts.alert_keys)",
    )
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(kept, (0, 0, 0, 0));

    let other = Actor::Internal {
        id: Component::new("not-the-hunter").expect("valid"),
    };
    let roots = root_count(db).await;
    assert!(matches!(
        service
            .submit_hunt(&other, &bucket, "splunk", "hunt", &hit)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(root_count(db).await, roots);
}

/// A run's roots and its state commit together, and a run that read a state another run has since
/// moved writes nothing: so no window is searched twice or skipped.
#[tokio::test]
async fn a_hunt_run_commits_its_roots_with_its_state() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let recorded = service
        .record_hunt_run(
            &hunter(),
            &bucket,
            &hunt_run(HuntState::default(), vec![hunt_submission()]),
        )
        .await
        .expect("records");
    let root = recorded.roots[0];
    let (alerted, origin, source): (Option<chrono::DateTime<chrono::Utc>>, Option<Value>, String) =
        sqlx::query_as(
            "SELECT alerted_at, origin, event_time_source::text FROM analysis.roots WHERE id = $1",
        )
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("the root");
    assert!(alerted.is_some(), "the hunt's detection makes it an alert");
    assert_eq!(
        origin,
        Some(json!({"alert_type": "hunter - splunk", "queue": "default"}))
    );
    assert_eq!(source, "query_time");
    let (description, signature): (String, Option<String>) = sqlx::query_as(
        "SELECT d.description, d.signature_family FROM analysis.detections d
         JOIN analysis.observables o ON o.id = d.observable_id WHERE d.root_id = $1 AND o.type = 'signature_id'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("the detection");
    assert_eq!(
        (description.as_str(), signature.as_deref()),
        ("hunt hunt (splunk) matched", Some("hunt"))
    );
    let stored = service
        .hunt_state(&hunter(), "splunk", "hunt")
        .await
        .expect("reads");
    assert_eq!(stored, hunt_run(HuntState::default(), vec![]).state);

    // a second run that read the state before the first committed: nothing written
    let roots = root_count(db).await;
    let stale = service
        .record_hunt_run(
            &hunter(),
            &bucket,
            &hunt_run(HuntState::default(), vec![hunt_submission()]),
        )
        .await;
    assert!(matches!(stale, Err(ServiceError::Conflict(_))), "{stale:?}");
    assert_eq!(root_count(db).await, roots);
    assert_eq!(
        service
            .hunt_state(&hunter(), "splunk", "hunt")
            .await
            .expect("reads"),
        stored
    );

    // and a component without the grant can't record one
    let other = Actor::Internal {
        id: Component::new("not-the-hunter").expect("valid"),
    };
    assert!(matches!(
        service
            .record_hunt_run(&other, &bucket, &hunt_run(stored.clone(), vec![]))
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
}

/// A grouped hunt's submission for one source address, keyed by its user.
fn grouped_hit(ip: &str, user: &str) -> HuntSubmission {
    let mut hit = hunt_submission();
    hit.submission.description = format!("hunt: {ip}");
    hit.dedup_key = Some(format!("00000000-0000-0000-0000-00000000a001:{user}"));
    hit.suppression_key = Some(ip.to_owned());
    hit.group_value = Some(json!(ip));
    hit.events = 2;
    hit
}

/// PLAN.md 6.5: each hit a hunt drops is a row, in the run's transaction: a group its suppression
/// drops, pointing at the root that group alerted with, and a duplicate of a live dedup key, pointing at
/// the root that made the key. A hit neither drops leaves no row, and a key past its 4 hours drops
/// nothing. The rows read back through `hunt_suppressions`, a page at a time.
#[tokio::test]
async fn a_suppressed_hit_leaves_a_row() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    service
        .sync_hunts(&hunter(), "splunk", &[loaded_hunt("a.yaml")])
        .await
        .expect("records");
    let uuid = "00000000-0000-0000-0000-00000000a001";
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hunts.suppressions")
            .fetch_one(db.pool())
            .await
            .expect("counts")
    };

    // 12:00: two groups alert; the third hit repeats the first's dedup key in the same run
    let mut first = hunt_run(
        HuntState::default(),
        vec![
            grouped_hit("10.9.9.9", "alice"),
            grouped_hit("10.8.8.8", "bob"),
            grouped_hit("10.7.7.7", "alice"),
        ],
    );
    first.state.last_alert_time = None;
    first.state.last_alert_times = alerted(
        &["10.9.9.9", "10.8.8.8", "10.7.7.7"],
        "2026-11-01T12:00:00Z",
    );
    let one = service
        .record_hunt_run(&hunter(), &bucket, &first)
        .await
        .expect("records");
    assert_eq!(one.roots.len(), 2, "the duplicate makes no root");
    assert_eq!(one.suppressions.len(), 1);
    let page = service
        .hunt_suppressions(&hunter(), uuid, None, None)
        .await
        .expect("reads");
    let duplicate = &page.suppressions[0];
    assert_eq!(duplicate.reason, SuppressionReason::Duplicate);
    assert_eq!(duplicate.key, "00000000-0000-0000-0000-00000000a001:alice");
    assert_eq!(duplicate.group_value, Some(json!("10.7.7.7")));
    assert_eq!(duplicate.description, "hunt: 10.7.7.7");
    assert_eq!(duplicate.events, 2);
    assert_eq!(
        duplicate.cause_root,
        Some(one.roots[0]),
        "the root that made the key"
    );
    assert_eq!(
        (duplicate.window_start, duplicate.window_end),
        (
            hunt_time("2026-11-01T12:00:00Z"),
            hunt_time("2026-11-01T16:00:00Z")
        )
    );
    assert_eq!(duplicate.decided_at, hunt_time("2026-11-01T12:00:00Z"));
    assert_eq!(
        duplicate.search_start,
        Some(hunt_time("2026-11-01T11:50:00Z"))
    );
    assert_eq!(page.next, None);

    // 12:10: 10.9.9.9 alerted at 12:00 and its suppression lasts an hour; 10.6.6.6 is new
    let read = service
        .hunt_state(&hunter(), "splunk", "hunt")
        .await
        .expect("reads");
    let mut second = hunt_run(read.clone(), vec![grouped_hit("10.6.6.6", "carol")]);
    second.at = hunt_time("2026-11-01T12:10:00Z");
    second.state.last_alert_time = None;
    second.state.last_alert_times = read.last_alert_times.clone();
    second
        .state
        .last_alert_times
        .insert("10.6.6.6".to_owned(), hunt_time("2026-11-01T12:10:00Z"));
    second.suppressed = vec![GroupSuppressed {
        key: "10.9.9.9".to_owned(),
        group_value: Some(json!("10.9.9.9")),
        description: "hunt: 10.9.9.9".to_owned(),
        event_time: hunt_time("2026-11-01T12:05:00Z"),
        events: 1,
        since: hunt_time("2026-11-01T12:00:00Z"),
        until: hunt_time("2026-11-01T13:00:00Z"),
        hit: grouped_hit("10.9.9.9", "dave"),
    }];
    // the same run, but read before the first committed, writes neither its roots nor its rows
    let stale = HuntRun {
        read: HuntState::default(),
        ..second.clone()
    };
    let (roots, rows) = (root_count(db).await, count().await);
    assert!(matches!(
        service.record_hunt_run(&hunter(), &bucket, &stale).await,
        Err(ServiceError::Conflict(_))
    ));
    assert_eq!((root_count(db).await, count().await), (roots, rows));
    let two = service
        .record_hunt_run(&hunter(), &bucket, &second)
        .await
        .expect("records");
    assert_eq!(
        two.roots.len(),
        1,
        "the new group alerts, and leaves no row"
    );
    assert_eq!(two.suppressions.len(), 1);
    let page = service
        .hunt_suppressions(&hunter(), uuid, None, None)
        .await
        .expect("reads");
    assert_eq!(page.suppressions.len(), 2);
    let group = &page.suppressions[0];
    assert_eq!(group.reason, SuppressionReason::Group);
    assert_eq!(group.key, "10.9.9.9");
    assert_eq!(
        group.cause_root,
        Some(one.roots[0]),
        "the root 10.9.9.9 alerted with"
    );
    assert_eq!(
        (group.window_start, group.window_end),
        (
            hunt_time("2026-11-01T12:00:00Z"),
            hunt_time("2026-11-01T13:00:00Z")
        )
    );
    assert_eq!(group.event_time, hunt_time("2026-11-01T12:05:00Z"));
    assert_eq!(group.decided_at, hunt_time("2026-11-01T12:10:00Z"));
    let audit = last_audit(db).await;
    assert_eq!(audit.details["suppressed"], 1);
    assert_eq!(audit.details["duplicates"], 0);

    // a page at a time, newest first
    let first_page = service
        .hunt_suppressions(&hunter(), uuid, Some(1), None)
        .await
        .expect("reads");
    assert_eq!(first_page.suppressions[0].id, group.id);
    let next = first_page.next.expect("another page");
    let last_page = service
        .hunt_suppressions(&hunter(), uuid, Some(1), Some(next))
        .await
        .expect("reads");
    assert_eq!(last_page.suppressions[0].id, duplicate.id);
    assert_eq!(last_page.next, None);
    for (limit, after) in [(Some(0), None), (Some(501), None), (None, Some(i64::MAX))] {
        assert!(matches!(
            service
                .hunt_suppressions(&hunter(), uuid, limit, after)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert!(matches!(
        service
            .hunt_suppressions(&hunter(), "no-such", None, None)
            .await,
        Err(ServiceError::NotFound(_))
    ));
    let other = Actor::Internal {
        id: Component::new("not-the-hunter").expect("valid"),
    };
    assert!(matches!(
        service.hunt_suppressions(&other, uuid, None, None).await,
        Err(ServiceError::PermissionDenied { .. })
    ));

    // 16:05: alice's key was made at 12:00, so it's gone, and her hit alerts with no row; the groups'
    // alert times have expired, so the roots they pointed to go too
    let read = service
        .hunt_state(&hunter(), "splunk", "hunt")
        .await
        .expect("reads");
    let mut third = hunt_run(read, vec![grouped_hit("10.5.5.5", "alice")]);
    third.at = hunt_time("2026-11-01T16:05:00Z");
    third.state.last_alert_time = None;
    third.state.last_alert_times = alerted(&["10.5.5.5"], "2026-11-01T16:05:00Z");
    let three = service
        .record_hunt_run(&hunter(), &bucket, &third)
        .await
        .expect("records");
    assert_eq!((three.roots.len(), three.suppressions.len()), (1, 0));
    let keys: Vec<(String, Uuid)> =
        sqlx::query_as("SELECT key, root FROM hunts.alert_keys ORDER BY key")
            .fetch_all(db.pool())
            .await
            .expect("reads");
    assert_eq!(keys, vec![("10.5.5.5".to_owned(), three.roots[0])]);
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM hunts.dedup_keys")
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(
        live, 2,
        "alice's new key and carol's of 12:10; bob's expired"
    );

    // 31 days on, the rows are past their retention and go with the next run
    let read = service
        .hunt_state(&hunter(), "splunk", "hunt")
        .await
        .expect("reads");
    let mut later = hunt_run(read, vec![]);
    later.at = hunt_time("2026-12-02T16:05:00Z");
    later.state.last_alert_time = None;
    service
        .record_hunt_run(&hunter(), &bucket, &later)
        .await
        .expect("records");
    assert_eq!(count().await, 0);
}

pub(crate) async fn validate_hunt_records_its_row(db: &Db) -> String {
    let service = service(db);
    let answer = service
        .validate_hunt(&admin(db).await, &|| (validation(), 7))
        .await
        .expect("validates");
    assert_eq!(answer, 7);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "validate_hunt".to_owned(),
            target: ("hunt_type".to_owned(), "splunk".to_owned()),
            before: None,
            after: None,
            details: json!({"target": "hunts/splunk/x.yaml", "type": "splunk", "name": "x", "uuid": "u",
                            "valid": true, "error": null, "events": 2, "roots": 1}),
        }
    );
    // one without hunt:write is refused before the validation runs
    let ran = std::sync::atomic::AtomicBool::new(false);
    let nobody = Actor::Internal {
        id: Component::new("nobody").expect("valid"),
    };
    assert!(matches!(
        service
            .validate_hunt(&nobody, &|| {
                ran.store(true, std::sync::atomic::Ordering::SeqCst);
                (validation(), ())
            })
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(!ran.load(std::sync::atomic::Ordering::SeqCst));
    row.action
}

#[test]
fn a_detection_search_is_ace3_s_pattern() {
    use ace_service::detection_search_pattern as search_pattern;
    assert_eq!(search_pattern("evil"), "%evil%");
    assert_eq!(search_pattern("100%_a\\b"), "%100\\%\\_a\\\\b%");
    assert_eq!(search_pattern("*.ru"), "%.ru");
    assert_eq!(search_pattern("evil.*"), "evil.%");
}

#[test]
fn hashes_never_expire_by_default_and_the_rest_take_90_days() {
    use ace_service::default_detection_expiry;
    let now = chrono::Utc::now();
    let kind = |name: &str| name.parse::<ace_results::ObservableKind>().expect("a type");
    assert_eq!(default_detection_expiry(kind("sha256"), now), None);
    assert_eq!(default_detection_expiry(kind("md5"), now), None);
    assert_eq!(
        default_detection_expiry(kind("fqdn"), now),
        Some(now + chrono::Duration::days(90))
    );
}

#[test]
fn a_detection_page_size_is_one_ace3_offers() {
    assert_eq!(ace_service::clamp_detection_page_size(100), 100);
    assert_eq!(ace_service::clamp_detection_page_size(7), 50);
}

#[test]
fn a_detection_value_is_checked_for_its_type() {
    use ace_service::detection_identity as identity;
    let sha = "AB".repeat(32);
    assert_eq!(
        identity("file", &format!(" {sha} ")).expect("a file").1,
        sha.to_ascii_lowercase()
    );
    assert!(identity("file", "not a hash").is_err());
    assert!(identity("no_such_type", "x").is_err());
    assert!(identity("fqdn", "").is_err());
    assert_eq!(
        identity("fqdn", " Evil.example ").expect("an fqdn").1,
        " Evil.example "
    );
}
