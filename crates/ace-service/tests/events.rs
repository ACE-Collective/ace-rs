use crate::common::*;

async fn threat_type_id(db: &Db, name: &str) -> i32 {
    sqlx::query_scalar("SELECT id FROM events.threat_types WHERE name = $1")
        .bind(name)
        .fetch_one(db.pool())
        .await
        .expect("a seeded type")
}

/// A user holding nothing to do with events.
async fn no_events(db: &Db) -> Actor {
    let id = UserId(Uuid::from_u128(0xE0));
    exists(db, &Holder::User(id)).await;
    user(id)
}

pub(crate) async fn set_event_status_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let id = event_with(db, "<b>status</b>", &[]).await;
    let uuid: Uuid = sqlx::query_scalar("SELECT uuid FROM events.events WHERE id = $1")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    let set = service
        .set_event_status(&actor, EventRef::Uuid(uuid), "CLOSED")
        .await
        .expect("sets");
    assert_eq!(set.status, "CLOSED");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_event_status".to_owned(),
            target: ("event".to_owned(), id.to_string()),
            before: Some(json!({"status": "OPEN"})),
            after: Some(json!({"status": "CLOSED"})),
            details: json!({"uuid": uuid, "name": "<b>status</b>"}),
        }
    );

    // the status it has, one that isn't one, no such event and a refusal have no row
    let rows = audit_rows(db).await.len();
    let same = service
        .set_event_status(&actor, EventRef::Id(id), "CLOSED")
        .await
        .expect("changes nothing");
    assert_eq!(same, set);
    assert!(matches!(
        service
            .set_event_status(&actor, EventRef::Id(id), "closed")
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .set_event_status(&actor, EventRef::Id(i64::MAX), "OPEN")
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .set_event_status(&no_events(db).await, EventRef::Id(id), "OPEN")
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn create_threat_type_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let made = service
        .create_threat_type(&actor, "<script>x</script>")
        .await
        .expect("adds");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "create_threat_type".to_owned(),
            target: ("threat_type".to_owned(), made.id.to_string()),
            before: None,
            after: Some(json!({"id": made.id, "name": "<script>x</script>"})),
            details: json!({}),
        }
    );

    // a taken name, one of ace3's seeded ones, a name that isn't one and a refusal have no row
    let rows = audit_rows(db).await.len();
    for taken in ["<script>x</script>", "ransomware"] {
        assert!(
            matches!(
                service.create_threat_type(&actor, taken).await,
                Err(ServiceError::Conflict(_))
            ),
            "{taken}"
        );
    }
    assert!(matches!(
        service.create_threat_type(&actor, " ").await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service
            .create_threat_type(&no_events(db).await, "refused")
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn rename_threat_type_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let made = service
        .create_threat_type(&actor, "before the rename")
        .await
        .expect("adds");
    let renamed = service
        .rename_threat_type(&actor, made.id, "after the rename")
        .await
        .expect("renames");
    assert_eq!(renamed.name, "after the rename");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "rename_threat_type".to_owned(),
            target: ("threat_type".to_owned(), made.id.to_string()),
            before: Some(json!({"name": "before the rename"})),
            after: Some(json!({"name": "after the rename"})),
            details: json!({}),
        }
    );

    let rows = audit_rows(db).await.len();
    assert_eq!(
        service
            .rename_threat_type(&actor, made.id, "after the rename")
            .await
            .expect("changes nothing"),
        renamed
    );
    assert!(matches!(
        service.rename_threat_type(&actor, made.id, "rat").await,
        Err(ServiceError::Conflict(_))
    ));
    assert!(matches!(
        service.rename_threat_type(&actor, i32::MAX, "x").await,
        Err(ServiceError::NotFound(_))
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn delete_threat_type_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let made = service
        .create_threat_type(&actor, "to delete")
        .await
        .expect("adds");
    service
        .delete_threat_type(&actor, made.id)
        .await
        .expect("deletes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_threat_type".to_owned(),
            target: ("threat_type".to_owned(), made.id.to_string()),
            before: Some(json!({"id": made.id, "name": "to delete"})),
            after: None,
            details: json!({}),
        }
    );

    // gone, and one that malware has stays, as in ace3
    let rows = audit_rows(db).await.len();
    assert!(matches!(
        service.delete_threat_type(&actor, made.id).await,
        Err(ServiceError::NotFound(_))
    ));
    let used = threat_type_id(db, "botnet").await;
    let malware = malware_named(db, "delete-guard").await;
    sqlx::query("INSERT INTO events.malware_threats VALUES ($1, $2)")
        .bind(malware)
        .bind(used)
        .execute(db.pool())
        .await
        .expect("maps");
    assert!(matches!(
        service.delete_threat_type(&actor, used).await,
        Err(ServiceError::Conflict(ref e)) if e.contains("used by 1 malware")
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn add_threat_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let malware = malware_named(db, "Emotet").await;
    let kind = threat_type_id(db, "downloader").await;
    let added = service
        .add_threat(&actor, malware, kind)
        .await
        .expect("adds");
    assert_eq!(added.threat_type_name, "downloader");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_threat".to_owned(),
            target: ("threat".to_owned(), format!("{malware}/{kind}")),
            before: None,
            after: Some(json!({
                "malware_id": malware,
                "malware_name": "Emotet",
                "threat_type_id": kind,
                "threat_type_name": "downloader",
            })),
            details: json!({}),
        }
    );

    // ace3's database refuses these with a 500; here they're a conflict and a 404
    let rows = audit_rows(db).await.len();
    assert!(matches!(
        service.add_threat(&actor, malware, kind).await,
        Err(ServiceError::Conflict(_))
    ));
    assert!(matches!(
        service.add_threat(&actor, i32::MAX, kind).await,
        Err(ServiceError::NotFound(ref e)) if e.contains("malware")
    ));
    assert!(matches!(
        service.add_threat(&actor, malware, i32::MAX).await,
        Err(ServiceError::NotFound(ref e)) if e.contains("threat type")
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn remove_threat_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let malware = malware_named(db, "Qakbot").await;
    let kind = threat_type_id(db, "infostealer").await;
    service
        .add_threat(&actor, malware, kind)
        .await
        .expect("adds");
    service
        .remove_threat(&actor, malware, kind)
        .await
        .expect("removes");
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_threat".to_owned(),
            target: ("threat".to_owned(), format!("{malware}/{kind}")),
            before: Some(json!({
                "malware_id": malware,
                "malware_name": "Qakbot",
                "threat_type_id": kind,
                "threat_type_name": "infostealer",
            })),
            after: None,
            details: json!({}),
        }
    );

    let rows = audit_rows(db).await.len();
    assert!(matches!(
        service.remove_threat(&actor, malware, kind).await,
        Err(ServiceError::NotFound(_))
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// ace3's events as its router serves them: by id or uuid, with its alerts, its malware and their threat
/// types, its owner, its tags and its alerts' tags (each root's own among them), and a disposition rolled up from its alerts'; the open
/// ones a page at a time; and the export's events. `event:read` is needed for each.
#[tokio::test]
async fn events_are_read_as_ace3_serves_them() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let reader = holding(&service, db, "event-reader", &[("event", "read")]).await;

    // two alerts, one dispositioned, one with tagged observables
    let first = alert(db).await;
    let second = alert(db).await;
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = now() - interval '1 hour', description = '<i>first</i>'
         WHERE id = $1",
    )
    .bind(first)
    .execute(db.pool())
    .await
    .expect("alerts");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(second)
        .execute(db.pool())
        .await
        .expect("alerts");
    service
        .disposition(&boss, first, "DELIVERY", None, None)
        .await
        .expect("dispositions");
    sqlx::query("UPDATE analysis.observables SET tags = '{zeta, Alpha}' WHERE root_id = $1")
        .bind(second)
        .execute(db.pool())
        .await
        .expect("tags");
    // the roots' own tags count too (PLAN.md decision 57), a tag an observable has as well once
    sqlx::query("UPDATE analysis.roots SET tags = '{from_hunt, zeta}' WHERE id = $1")
        .bind(first)
        .execute(db.pool())
        .await
        .expect("tags the root");

    let hostile = "<script>alert(1)</script>";
    let id = event_with(db, hostile, &[second, first]).await;
    let campaign: i32 =
        sqlx::query_scalar("INSERT INTO events.campaigns (name) VALUES ('APT-x') RETURNING id")
            .fetch_one(db.pool())
            .await
            .expect("a campaign");
    let emotet = malware_named(db, "Emotet").await;
    for kind in ["downloader", "botnet"] {
        let kind = threat_type_id(db, kind).await;
        service
            .add_threat(&boss, emotet, kind)
            .await
            .expect("a threat");
    }
    let bare = malware_named(db, "Unnamed").await;
    sqlx::query(
        "UPDATE events.events SET owner_id = $2, campaign_id = $3, comment = $4,
             alert_time = '2026-03-04T05:06:07Z' WHERE id = $1",
    )
    .bind(id)
    .bind(Uuid::from_u128(0xAD))
    .bind(campaign)
    .bind(hostile)
    .execute(db.pool())
    .await
    .expect("records");
    for malware in [emotet, bare] {
        sqlx::query("INSERT INTO events.event_malware VALUES ($1, $2)")
            .bind(id)
            .bind(malware)
            .execute(db.pool())
            .await
            .expect("records malware");
    }
    sqlx::query("INSERT INTO events.event_tags VALUES ($1, 'phish-kit'), ($1, 'Campaign')")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("tags the event");

    let event = service
        .event(&reader, EventRef::Id(id))
        .await
        .expect("reads");
    assert_eq!(event.name, hostile, "as it was written");
    assert_eq!(event.comment.as_deref(), Some(hostile));
    assert_eq!(
        (
            event.status.as_str(),
            event.remediation.as_str(),
            event.kind.as_str(),
            event.vector.as_str(),
            event.risk_level.as_str(),
            event.prevention_tool.as_str(),
        ),
        (
            "OPEN",
            "not remediated",
            "phish",
            "corporate email",
            "0",
            "response team"
        ),
        "ace3's defaults"
    );
    assert_eq!(event.campaign.as_deref(), Some("APT-x"));
    let owner = event.owner.clone().expect("an owner");
    assert_eq!(owner.id, UserId(Uuid::from_u128(0xAD)));
    assert_eq!(event.disposition, "DELIVERY", "its alerts' highest");
    assert_eq!(
        event.alerts.iter().map(|a| a.id).collect::<Vec<_>>(),
        [first, second],
        "oldest alert first"
    );
    assert_eq!(event.alerts[0].title, "<i>first</i>");
    assert_eq!(event.alerts[0].disposition.as_deref(), Some("DELIVERY"));
    assert_eq!(
        event.alerts[0]
            .dispositioned_by
            .as_ref()
            .map(|a| a.kind.as_str()),
        Some("user")
    );
    assert_eq!(event.alerts[1].disposition, None);
    assert_eq!(event.tags, ["Campaign", "phish-kit"]);
    assert_eq!(event.alert_tags, ["Alpha", "from_hunt", "zeta"]);
    assert_eq!(
        event.alerts[0].tags,
        ["from_hunt", "zeta"],
        "the first root's own"
    );
    assert_eq!(event.alerts[1].tags, ["Alpha", "zeta"]);
    assert_eq!(
        event
            .malware
            .iter()
            .map(|m| (m.name.as_str(), m.threat_types.clone()))
            .collect::<Vec<_>>(),
        [
            ("Emotet", vec!["botnet".to_owned(), "downloader".to_owned()]),
            ("Unnamed", vec![]),
        ]
    );
    assert_eq!(event.threat_types(), ["botnet", "downloader"]);
    assert_eq!(
        service
            .event(&reader, EventRef::Uuid(event.uuid))
            .await
            .expect("reads"),
        event,
        "by its uuid too"
    );
    for missing in [EventRef::Id(i64::MAX), EventRef::Uuid(Uuid::nil())] {
        assert!(matches!(
            service.event(&reader, missing).await,
            Err(ServiceError::NotFound(_))
        ));
    }

    // an event with no alerts is DELIVERY, as ace3's roll-up has it, and only open events are listed
    let empty = event_with(db, "empty", &[]).await;
    let closed = event_with(db, "closed", &[first]).await;
    service
        .set_event_status(&boss, EventRef::Id(closed), "CLOSED")
        .await
        .expect("closes");
    let page = service.open_events(&reader, None, 1).await.expect("lists");
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0], event);
    assert_eq!(page.next, Some(id));
    let page = service
        .open_events(&reader, page.next, 1)
        .await
        .expect("lists");
    assert_eq!(page.events[0].id, empty);
    assert_eq!(page.events[0].disposition, "DELIVERY");
    assert_eq!(page.next, None, "the closed one isn't open");
    for limit in [0, ace_service::MAX_EVENTS_PAGE + 1] {
        assert!(matches!(
            service.open_events(&reader, None, limit).await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }

    // the export's events, in id order, leaving out an id with no event
    let exported = service
        .events_for_export(&reader, &[closed, i64::MAX, id])
        .await
        .expect("exports");
    assert_eq!(
        exported.iter().map(|e| e.id).collect::<Vec<_>>(),
        [id, closed]
    );
    let too_many: Vec<i64> = (0..=ace_service::MAX_EXPORT_EVENTS as i64).collect();
    assert!(matches!(
        service.events_for_export(&reader, &too_many).await,
        Err(ServiceError::TooLarge(_))
    ));

    // threat types by name, and the threats by malware
    let types = service.threat_types(&reader).await.expect("lists");
    assert_eq!(types.len(), 13, "ace3's seeded list");
    let names: Vec<&str> = types.iter().map(|t| t.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted);
    let botnet = threat_type_id(db, "botnet").await;
    assert_eq!(
        service
            .threat_type(&reader, botnet)
            .await
            .expect("reads")
            .name,
        "botnet"
    );
    let threats = service.threats(&reader, Some(emotet)).await.expect("lists");
    assert_eq!(
        threats
            .iter()
            .map(|t| t.threat_type_name.as_str())
            .collect::<Vec<_>>(),
        ["botnet", "downloader"]
    );
    assert!(
        service
            .threats(&reader, Some(bare))
            .await
            .expect("lists")
            .is_empty()
    );
    assert_eq!(
        service.threats(&reader, None).await.expect("lists"),
        threats
    );

    // a reader can't write, and someone with no event permission can't read
    assert!(matches!(
        service.create_threat_type(&reader, "nope").await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
    let outsider = no_events(db).await;
    let refused = [
        service.event(&outsider, EventRef::Id(id)).await.map(|_| ()),
        service.open_events(&outsider, None, 10).await.map(|_| ()),
        service
            .events_for_export(&outsider, &[id])
            .await
            .map(|_| ()),
        service.threat_types(&outsider).await.map(|_| ()),
        service.threat_type(&outsider, botnet).await.map(|_| ()),
        service.threats(&outsider, None).await.map(|_| ()),
        service.closed_events(&outsider, None, 10).await.map(|_| ()),
    ];
    for result in refused {
        assert!(matches!(
            result,
            Err(ServiceError::PermissionDenied { ref permission, .. })
                if permission.to_string() == "event:read"
        ));
    }

    // an alert that's deleted leaves its events
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(second)
        .execute(db.pool())
        .await
        .expect("deletes");
    let event = service
        .event(&reader, EventRef::Id(id))
        .await
        .expect("reads");
    assert_eq!(event.alerts.len(), 1);
    assert_eq!(
        event.alert_tags,
        ["from_hunt", "zeta"],
        "the first alert's own, and none of the deleted one's"
    );
}

/// A root made an alert at `at`.
async fn alert_at(db: &Db, at: &str) -> Uuid {
    let root = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = $2::timestamptz WHERE id = $1")
        .bind(root)
        .bind(at)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    root
}

fn new_event(name: &str) -> EventChoice {
    EventChoice::New(NewEvent {
        name: name.to_owned(),
        ..NewEvent::default()
    })
}

/// The alerts in an event, by id.
async fn in_event(db: &Db, event: i64) -> BTreeSet<Uuid> {
    sqlx::query_scalar("SELECT root_id FROM events.event_alerts WHERE event_id = $1")
        .bind(event)
        .fetch_all(db.pool())
        .await
        .expect("reads")
        .into_iter()
        .collect()
}

pub(crate) async fn add_to_event_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let older = alert_at(db, "2026-01-02T03:04:05Z").await;
    let newer = alert_at(db, "2026-01-03T00:00:00Z").await;
    let not_an_alert = alert(db).await;
    let gone = Uuid::from_u128(0x6011E);
    let times = EventTimes {
        event_time: Some(at("2026-01-01T00:00:00Z")),
        alert_time: Some(at("2026-01-02T03:04:05Z")),
        ownership_time: Some(at("2026-01-02T03:04:05Z")),
        ..EventTimes::default()
    };
    let added = service
        .add_to_event(
            &actor,
            &EventChoice::New(NewEvent {
                name: "  <b>new</b> event  ".to_owned(),
                comment: Some("first look".to_owned()),
                times,
            }),
            &[newer, older, gone, not_an_alert, older],
        )
        .await
        .expect("adds");
    assert!(added.made);
    assert_eq!(added.added, [newer, older]);
    assert_eq!(added.missing, [gone, not_an_alert]);
    assert!(added.already.is_empty());
    let event = &added.event;
    assert_eq!(event.name, "<b>new</b> event", "trimmed, as ace3 trims it");
    assert_eq!(
        event.creation_date.to_string(),
        "2026-01-02",
        "its oldest alert's day"
    );
    assert_eq!(
        (
            event.status.as_str(),
            event.remediation.as_str(),
            event.kind.as_str(),
            event.vector.as_str(),
            event.risk_level.as_str(),
            event.prevention_tool.as_str(),
        ),
        (
            "OPEN",
            "not remediated",
            "phish",
            "corporate email",
            "0",
            "response team"
        ),
        "ace3's defaults: the first of each by id, the risk level first by value"
    );
    assert_eq!(event.owner.as_ref().map(|o| o.id), Some(actor_id(&actor)));
    assert_eq!(event.comment.as_deref(), Some("first look"));
    assert_eq!(event.event_time, times.event_time);
    assert_eq!(event.contain_time, None);
    assert_eq!(in_event(db, event.id).await, BTreeSet::from([older, newer]));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_to_event".to_owned(),
            target: ("event".to_owned(), event.id.to_string()),
            before: None,
            after: Some(json!({
                "uuid": event.uuid,
                "creation_date": "2026-01-02",
                "name": "<b>new</b> event",
                "status": "OPEN",
                "remediation": "not remediated",
                "type": "phish",
                "vector": "corporate email",
                "risk_level": "0",
                "prevention_tool": "response team",
                "comment": "first look",
                "event_time": "2026-01-01T00:00:00Z",
                "alert_time": "2026-01-02T03:04:05Z",
                "ownership_time": "2026-01-02T03:04:05Z",
                "disposition_time": null,
                "contain_time": null,
                "remediation_time": null,
                "owner": Uuid::from_u128(0xAD),
                "alerts": [newer, older],
            })),
            details: json!({
                "uuid": event.uuid,
                "name": "<b>new</b> event",
                "missing": [gone, not_an_alert],
            }),
        }
    );

    // to an event that exists, by its id: one row naming the alert it added
    let third = alert_at(db, "2026-01-04T00:00:00Z").await;
    let again = service
        .add_to_event(
            &actor,
            &EventChoice::Existing(EventRef::Id(event.id)),
            &[older, third],
        )
        .await
        .expect("adds");
    assert!(!again.made);
    assert_eq!(again.added, [third]);
    assert_eq!(again.already, [older]);
    let second_row = last_audit(db).await;
    assert_eq!(
        second_row,
        AuditRow {
            actor: boss_json(),
            action: "add_to_event".to_owned(),
            target: ("event".to_owned(), event.id.to_string()),
            before: None,
            after: Some(json!({"alerts": [third]})),
            details: json!({"uuid": event.uuid, "name": "<b>new</b> event", "missing": []}),
        }
    );

    // nothing new to add, a name or times that aren't, too many, no such event and a refusal have no row
    let rows = audit_rows(db).await.len();
    let same = service
        .add_to_event(
            &actor,
            &EventChoice::Existing(EventRef::Uuid(event.uuid)),
            &[older, gone],
        )
        .await
        .expect("changes nothing");
    assert!(same.added.is_empty());
    assert_eq!(same.missing, [gone]);
    for name in [
        "",
        "   ",
        "a\nb",
        &"x".repeat(ace_service::MAX_EVENT_NAME_CHARS + 1),
    ] {
        assert!(
            matches!(
                service
                    .add_to_event(&actor, &new_event(name), &[older])
                    .await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{name:?}"
        );
    }
    let out_of_order = EventChoice::New(NewEvent {
        name: "bad times".to_owned(),
        comment: None,
        times: EventTimes {
            event_time: Some(at("2026-01-02T00:00:00Z")),
            remediation_time: Some(at("2026-01-01T00:00:00Z")),
            ..EventTimes::default()
        },
    });
    assert!(matches!(
        service.add_to_event(&actor, &out_of_order, &[older]).await,
        Err(ServiceError::InvalidRequest(ref why)) if why.contains("out of order")
    ));
    let too_long = EventChoice::New(NewEvent {
        name: "long comment".to_owned(),
        comment: Some("x".repeat(ace_service::MAX_EVENT_COMMENT_CHARS + 1)),
        times: EventTimes::default(),
    });
    assert!(matches!(
        service.add_to_event(&actor, &too_long, &[older]).await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let too_many: Vec<Uuid> = (0..=ace_service::MAX_EVENT_ALERTS as u128)
        .map(Uuid::from_u128)
        .collect();
    assert!(matches!(
        service
            .add_to_event(&actor, &new_event("too many"), &too_many)
            .await,
        Err(ServiceError::TooLarge(_))
    ));
    assert!(matches!(
        service
            .add_to_event(
                &actor,
                &EventChoice::Existing(EventRef::Id(i64::MAX)),
                &[older]
            )
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .add_to_event(&no_events(db).await, &new_event("refused"), &[older])
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// ace3's rules for adding to an event: a new event's name taken on its day adds to that one, even when
/// several analysts make it at once; another day's is another event; a new event with none of its alerts
/// left is dated today; a closed event takes alerts; an alert added by two at once is in it once; and the
/// form's closed events come a page at a time, newest first.
#[tokio::test]
async fn adding_to_an_event_follows_ace3_s_rules() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let writer = holding(&service, db, "event-writer", &[("event", "write")]).await;

    let first = alert_at(db, "2026-03-01T08:00:00Z").await;
    let made = service
        .add_to_event(
            &writer,
            &EventChoice::New(NewEvent {
                name: "Phish".to_owned(),
                comment: Some("the first".to_owned()),
                times: EventTimes::default(),
            }),
            &[first],
        )
        .await
        .expect("makes it");
    assert!(made.made);
    assert_eq!(
        made.event.owner.as_ref().map(|o| o.username.as_str()),
        Some("event-writer")
    );

    // the same name on the same day is the same event, keeping its comment
    let second = alert_at(db, "2026-03-01T23:59:59Z").await;
    let found = service
        .add_to_event(
            &writer,
            &EventChoice::New(NewEvent {
                name: " Phish ".to_owned(),
                comment: Some("ignored".to_owned()),
                times: EventTimes::default(),
            }),
            &[second],
        )
        .await
        .expect("adds to it");
    assert!(!found.made);
    assert_eq!(found.event.id, made.event.id);
    assert_eq!(found.event.comment.as_deref(), Some("the first"));
    assert_eq!(found.added, [second]);
    // another day's is another event
    let next_day = alert_at(db, "2026-03-02T00:00:00Z").await;
    let other = service
        .add_to_event(&writer, &new_event("Phish"), &[next_day])
        .await
        .expect("makes another");
    assert!(other.made);
    assert_ne!(other.event.id, made.event.id);
    // none of its alerts left: dated today
    let today = service
        .add_to_event(&writer, &new_event("all gone"), &[Uuid::from_u128(0xDEAD)])
        .await
        .expect("makes it");
    assert!(today.made);
    assert_eq!(today.event.creation_date, chrono::Utc::now().date_naive());
    assert!(today.event.alerts.is_empty());

    // several making one event at once: one makes it, the others add to it, and none fails
    let racers: Vec<Uuid> = {
        let mut racers = Vec::new();
        for _ in 0..8 {
            racers.push(alert_at(db, "2026-04-01T12:00:00Z").await);
        }
        racers
    };
    let mut racing = tokio::task::JoinSet::new();
    for alert in racers.iter().copied() {
        let service = service.clone();
        let writer = writer.clone();
        racing.spawn(async move {
            service
                .add_to_event(&writer, &new_event("at once"), &[alert])
                .await
        });
    }
    let results: Vec<_> = racing
        .join_all()
        .await
        .into_iter()
        .map(|r| r.expect("each succeeds"))
        .collect();
    assert_eq!(results.iter().filter(|r| r.made).count(), 1);
    let race_event = results[0].event.id;
    assert!(results.iter().all(|r| r.event.id == race_event));
    assert_eq!(
        in_event(db, race_event).await,
        racers.iter().copied().collect()
    );

    // one alert added to one event by several at once is in it once
    let shared = alert_at(db, "2026-04-02T00:00:00Z").await;
    let mut racing = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let service = service.clone();
        let writer = writer.clone();
        racing.spawn(async move {
            service
                .add_to_event(
                    &writer,
                    &EventChoice::Existing(EventRef::Id(race_event)),
                    &[shared],
                )
                .await
        });
    }
    let added: usize = racing
        .join_all()
        .await
        .into_iter()
        .map(|r| r.expect("each succeeds").added.len())
        .sum();
    assert_eq!(added, 1);

    // a closed event takes alerts
    service
        .set_event_status(&boss, EventRef::Id(other.event.id), "CLOSED")
        .await
        .expect("closes");
    let late = alert_at(db, "2026-03-05T00:00:00Z").await;
    let to_closed = service
        .add_to_event(
            &writer,
            &EventChoice::Existing(EventRef::Id(other.event.id)),
            &[late],
        )
        .await
        .expect("adds");
    assert_eq!(to_closed.added, [late]);
    assert_eq!(to_closed.event.status, "CLOSED");

    // the closed events a page at a time, newest first
    service
        .set_event_status(&boss, EventRef::Id(made.event.id), "CLOSED")
        .await
        .expect("closes");
    service
        .set_event_status(&boss, EventRef::Id(race_event), "CLOSED")
        .await
        .expect("closes");
    let reader = holding(&service, db, "event-reader", &[("event", "read")]).await;
    let page = service
        .closed_events(&reader, None, 2)
        .await
        .expect("lists");
    assert_eq!(
        page.events.iter().map(|e| e.id).collect::<Vec<_>>(),
        [race_event, other.event.id],
        "2026-04-01, then 2026-03-02"
    );
    assert_eq!(page.next, Some(other.event.id));
    let page = service
        .closed_events(&reader, page.next, 2)
        .await
        .expect("lists");
    assert_eq!(
        page.events.iter().map(|e| e.id).collect::<Vec<_>>(),
        [made.event.id]
    );
    assert_eq!(page.next, None);
    for limit in [0, ace_service::MAX_EVENTS_PAGE + 1] {
        assert!(matches!(
            service.closed_events(&reader, None, limit).await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    // a reader can't add
    assert!(matches!(
        service.add_to_event(&reader, &new_event("reader's"), &[first]).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
}

/// The event list's filters are checked and spelt canonically, and refused past their bounds or with a
/// value of the wrong shape.
#[test]
fn the_event_list_s_filters_are_checked() {
    use ace_service::{EventFilters, EventOwnerFilter, EventSort};
    let filters = EventFilters {
        created: Some("  ".to_owned()),
        statuses: vec![" OPEN ".to_owned(), "OPEN".to_owned(), String::new()],
        owners: vec![
            EventOwnerFilter::User(Uuid::from_u128(2)),
            EventOwnerFilter::Nobody,
            EventOwnerFilter::User(Uuid::from_u128(2)),
        ],
        kind: Some(" phish ".to_owned()),
        observable_type: Some("ipv4".to_owned()),
        observable_value: Some(" 10.0.0.1 ".to_owned()),
        malware: vec![3, 1, 3],
        ..EventFilters::default()
    }
    .check()
    .expect("checks");
    assert_eq!(filters.created, None, "an empty range is no filter");
    assert_eq!(filters.statuses, ["OPEN"]);
    assert_eq!(
        filters.owners,
        [
            EventOwnerFilter::Nobody,
            EventOwnerFilter::User(Uuid::from_u128(2))
        ]
    );
    assert_eq!(filters.kind.as_deref(), Some("phish"));
    assert_eq!(filters.observable_value.as_deref(), Some("10.0.0.1"));
    assert_eq!(filters.malware, [1, 3]);
    assert_eq!(EventFilters::ace3_default().statuses, ["OPEN"]);

    for bad in [
        EventFilters {
            created: Some("last tuesday".to_owned()),
            ..EventFilters::default()
        },
        EventFilters {
            observable_type: Some("no-such-type".to_owned()),
            ..EventFilters::default()
        },
        EventFilters {
            tags: vec!["a\nb".to_owned()],
            ..EventFilters::default()
        },
        EventFilters {
            kind: Some("x".repeat(257)),
            ..EventFilters::default()
        },
        EventFilters {
            statuses: (0..=ace_service::MAX_EVENT_FILTER_VALUES)
                .map(|n| n.to_string())
                .collect(),
            ..EventFilters::default()
        },
        EventFilters {
            campaigns: (0..=ace_service::MAX_EVENT_FILTER_IDS as i32).collect(),
            ..EventFilters::default()
        },
    ] {
        assert!(
            matches!(bad.check(), Err(ServiceError::InvalidRequest(_))),
            "{bad:?}"
        );
    }
    for sort in EventSort::ALL {
        assert_eq!(EventSort::named(sort.as_str()), Some(*sort));
    }
    assert_eq!(EventSort::named("risk_level"), Some(EventSort::RiskLevel));
    assert_eq!(EventSort::named("nope"), None);
}

/// Sets an event's fields by SQL: its day, status, type, vector, risk level, prevention tool,
/// remediation, campaign and owner, by value.
#[allow(clippy::too_many_arguments)]
async fn shape_event(
    db: &Db,
    id: i64,
    day: &str,
    status: &str,
    kind: &str,
    risk: &str,
    campaign: Option<i32>,
    owner: Option<Uuid>,
) {
    sqlx::query(
        "UPDATE events.events SET creation_date = $2::date,
             status_id = (SELECT id FROM events.statuses WHERE value = $3),
             type_id = (SELECT id FROM events.types WHERE value = $4),
             risk_level_id = (SELECT id FROM events.risk_levels WHERE value = $5),
             campaign_id = $6, owner_id = $7
         WHERE id = $1",
    )
    .bind(id)
    .bind(day)
    .bind(status)
    .bind(kind)
    .bind(risk)
    .bind(campaign)
    .bind(owner)
    .execute(db.pool())
    .await
    .expect("shapes the event");
}

/// Every page of the list for a query, as ids, following the cursors.
async fn every_page(
    service: &Service,
    actor: &Actor,
    query: &ace_service::EventQuery,
    limit: u32,
) -> Vec<i64> {
    let mut ids = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = service
            .event_list(actor, query, after.as_deref(), limit)
            .await
            .expect("lists");
        assert!(page.events.len() <= limit as usize);
        ids.extend(page.events.iter().map(|e| e.id));
        match page.next {
            Some(next) => after = Some(next),
            None => return ids,
        }
    }
}

/// The event list, through the service: every filter ace-rs has a field for, each sort both ways with the id
/// breaking ties, a keyset that pages through each once, the cursor checked, the total, hostile text as
/// data, and `event:read`; the filters' choices; and an event's alerts with their state and tags.
#[tokio::test]
async fn the_event_list_filters_sorts_and_pages_as_ace3_does() {
    use ace_service::{EventFilters, EventOwnerFilter, EventQuery, EventSort};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let boss = admin(db).await;
    let reader = holding(&service, db, "event-list-reader", &[("event", "read")]).await;
    let owner = actor_id(&reader).0;

    // alerts: one dispositioned DAMAGE, one FALSE_POSITIVE, one open and still running with a tag
    let damage = alert(db).await;
    let false_positive = alert(db).await;
    let running = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = now(), pass = 1, completed_pass = 1")
        .execute(db.pool())
        .await
        .expect("alerts");
    sqlx::query("UPDATE analysis.roots SET pass = 2 WHERE id = $1")
        .bind(running)
        .execute(db.pool())
        .await
        .expect("runs");
    service
        .disposition(&boss, damage, "DAMAGE", None, None)
        .await
        .expect("dispositions");
    service
        .disposition(&boss, false_positive, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions");
    // a disposition can start a pass, so the two dispositioned ones are made idle after
    sqlx::query("UPDATE analysis.roots SET completed_pass = pass WHERE id <> $1")
        .bind(running)
        .execute(db.pool())
        .await
        .expect("completes");
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value, tags)
         VALUES ($1, 'ipv4', '10.0.0.9', '{beta, Alpha}')",
    )
    .bind(running)
    .execute(db.pool())
    .await
    .expect("an observable");

    let hostile = "<script>alert(1)</script>";
    let campaign: i32 =
        sqlx::query_scalar("INSERT INTO events.campaigns (name) VALUES ('APT-x') RETURNING id")
            .fetch_one(db.pool())
            .await
            .expect("a campaign");
    let emotet = malware_named(db, "Emotet").await;
    // a: DAMAGE, b: FALSE_POSITIVE + the running alert, c: none (DELIVERY), d: closed, e: open, hostile
    let a = event_with(db, "alpha", &[damage]).await;
    let b = event_with(db, "bravo", &[false_positive, running]).await;
    let c = event_with(db, "charlie", &[]).await;
    let d = event_with(db, "delta", &[]).await;
    let e = event_with(db, hostile, &[]).await;
    shape_event(
        db,
        a,
        "2026-01-05",
        "OPEN",
        "phish",
        "3",
        Some(campaign),
        Some(owner),
    )
    .await;
    shape_event(db, b, "2026-01-05", "OPEN", "recon", "1", None, None).await;
    shape_event(db, c, "2026-01-03", "OPEN", "phish", "2", None, Some(owner)).await;
    shape_event(
        db,
        d,
        "2026-01-04",
        "CLOSED",
        "phish",
        "0",
        Some(campaign),
        None,
    )
    .await;
    shape_event(db, e, "2026-01-01", "OPEN", "pentest", "1", None, None).await;
    sqlx::query("INSERT INTO events.event_malware VALUES ($1, $2)")
        .bind(c)
        .bind(emotet)
        .execute(db.pool())
        .await
        .expect("records malware");
    sqlx::query("INSERT INTO events.event_tags VALUES ($1, 'kit'), ($2, 'other')")
        .bind(e)
        .bind(d)
        .execute(db.pool())
        .await
        .expect("tags");

    let list = |filters: EventFilters| {
        let query = EventQuery {
            filters,
            ..EventQuery::default()
        };
        let (service, reader) = (&service, &reader);
        async move { every_page(service, reader, &query, 2).await }
    };
    let all = || EventFilters::default();

    // ace3's list as it opens: the open events, newest first, the id breaking the tie between a and b
    assert_eq!(
        every_page(&service, &reader, &EventQuery::default(), 2).await,
        [b, a, c, e]
    );
    assert_eq!(list(all()).await, [b, a, d, c, e], "every status");
    let first = service
        .event_list(&reader, &EventQuery::default(), None, 3)
        .await
        .expect("lists");
    assert_eq!(first.total, 4);
    let hostile_event = first.events.iter().find(|ev| ev.id == e);
    assert!(hostile_event.is_none(), "not on the first page of 3");
    let rest = service
        .event_list(&reader, &EventQuery::default(), first.next.as_deref(), 3)
        .await
        .expect("lists");
    assert_eq!(rest.events[0].name, hostile, "as it was written");
    assert_eq!(rest.next, None);
    assert_eq!(rest.total, 4);

    // each filter
    assert_eq!(
        list(EventFilters {
            created: Some("01-03-2026 00:00 - 01-04-2026 23:59".to_owned()),
            ..all()
        })
        .await,
        [d, c]
    );
    assert_eq!(
        list(EventFilters {
            dispositions: vec!["DAMAGE".to_owned(), "DELIVERY".to_owned()],
            ..all()
        })
        .await,
        [a, d, c, e],
        "the rolled-up disposition, DELIVERY with no alerts"
    );
    assert_eq!(
        list(EventFilters {
            dispositions: vec!["FALSE_POSITIVE".to_owned()],
            ..all()
        })
        .await,
        [b],
        "an open alert doesn't outrank a dispositioned one"
    );
    assert_eq!(
        list(EventFilters {
            statuses: vec!["CLOSED".to_owned()],
            ..all()
        })
        .await,
        [d]
    );
    assert_eq!(
        list(EventFilters {
            owners: vec![EventOwnerFilter::User(owner)],
            ..all()
        })
        .await,
        [a, c]
    );
    assert_eq!(
        list(EventFilters {
            owners: vec![EventOwnerFilter::Nobody],
            ..all()
        })
        .await,
        [b, d, e]
    );
    assert_eq!(
        list(EventFilters {
            owners: vec![EventOwnerFilter::Nobody, EventOwnerFilter::User(owner)],
            ..all()
        })
        .await,
        [b, a, d, c, e]
    );
    assert_eq!(
        list(EventFilters {
            kind: Some("phish".to_owned()),
            risk_level: Some("0".to_owned()),
            ..all()
        })
        .await,
        [d]
    );
    assert_eq!(
        list(EventFilters {
            vector: Some("corporate email".to_owned()),
            prevention_tool: Some("response team".to_owned()),
            ..all()
        })
        .await
        .len(),
        5,
        "ace3's defaults"
    );
    assert!(
        list(EventFilters {
            vector: Some("usb".to_owned()),
            ..all()
        })
        .await
        .is_empty()
    );
    assert!(
        list(EventFilters {
            kind: Some(hostile.to_owned()),
            ..all()
        })
        .await
        .is_empty(),
        "hostile text is a value"
    );
    for (kind, value, want) in [
        (Some("ipv4"), Some("10.0.0.9"), vec![b]),
        (None, Some("10.0.0.9"), vec![b]),
        (Some("ipv4"), None, vec![b]),
        (Some("fqdn"), None, vec![b, a]),
        (Some("fqdn"), Some("evil.example.com"), vec![b, a]),
        (None, Some("10.0.0"), vec![]),
        (Some("fqdn"), Some("10.0.0.9"), vec![]),
    ] {
        assert_eq!(
            list(EventFilters {
                observable_type: kind.map(str::to_owned),
                observable_value: value.map(str::to_owned),
                ..all()
            })
            .await,
            want,
            "{kind:?} {value:?}"
        );
    }
    assert_eq!(
        list(EventFilters {
            tags: vec!["kit".to_owned(), "other".to_owned()],
            ..all()
        })
        .await,
        [d, e]
    );
    assert!(
        list(EventFilters {
            tags: vec!["Alpha".to_owned()],
            ..all()
        })
        .await
        .is_empty(),
        "an alert's tag isn't the event's"
    );
    assert_eq!(
        list(EventFilters {
            malware: vec![emotet],
            ..all()
        })
        .await,
        [c]
    );
    assert_eq!(
        list(EventFilters {
            campaigns: vec![campaign, i32::MAX],
            ..all()
        })
        .await,
        [a, d]
    );

    // each sort both ways, paged two at a time, each event once, the id breaking ties
    let sorted = |sort: EventSort, descending: bool| {
        let query = EventQuery {
            filters: all(),
            sort,
            descending,
        };
        let (service, reader) = (&service, &reader);
        async move { every_page(service, reader, &query, 2).await }
    };
    for (sort, ascending) in [
        (EventSort::Date, vec![e, c, d, a, b]),
        // type, vector, name: pentest, phish (alpha, charlie, delta), recon
        (EventSort::Event, vec![e, a, c, d, b]),
        // none first going up, then APT-x
        (EventSort::Campaign, vec![b, c, e, a, d]),
        (EventSort::RiskLevel, vec![d, b, e, c, a]),
        // FALSE_POSITIVE 20, DELIVERY 100, DAMAGE 160
        (EventSort::Disposition, vec![b, c, d, e, a]),
        (EventSort::Prevention, vec![a, b, c, d, e]),
        (EventSort::Remediation, vec![a, b, c, d, e]),
        (EventSort::Status, vec![d, a, b, c, e]),
        // nobody first, then the reader's username
        (EventSort::Owner, vec![b, d, e, a, c]),
    ] {
        assert_eq!(sorted(sort, false).await, ascending, "{sort:?} up");
        let mut descending = ascending.clone();
        descending.reverse();
        assert_eq!(sorted(sort, true).await, descending, "{sort:?} down");
    }

    // a cursor of another order, a broken one, and a page past the end
    let page = service
        .event_list(&reader, &EventQuery::default(), None, 1)
        .await
        .expect("lists");
    let cursor = page.next.expect("more");
    let other = EventQuery {
        descending: false,
        ..EventQuery::default()
    };
    for bad in [
        cursor.as_str(),
        "date.desc.1",
        "date.desc.1.zz",
        "nope.desc.1.5b5d",
    ] {
        let query = if bad == cursor {
            &other
        } else {
            &EventQuery::default()
        };
        assert!(
            matches!(
                service.event_list(&reader, query, Some(bad), 10).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad}"
        );
    }
    for limit in [0, ace_service::MAX_EVENTS_PAGE + 1] {
        assert!(matches!(
            service
                .event_list(&reader, &EventQuery::default(), None, limit)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let bad_filter = EventQuery {
        filters: EventFilters {
            created: Some("whenever".to_owned()),
            ..all()
        },
        ..EventQuery::default()
    };
    assert!(matches!(
        service.event_list(&reader, &bad_filter, None, 10).await,
        Err(ServiceError::InvalidRequest(_))
    ));

    // an event's alerts with their state and tags, and whether one still runs
    let bravo = service
        .event(&reader, EventRef::Id(b))
        .await
        .expect("reads");
    let states: Vec<(Uuid, ace_service::AnalysisState, Vec<String>)> = bravo
        .alerts
        .iter()
        .map(|alert| (alert.id, alert.analysis, alert.tags.clone()))
        .collect();
    assert!(states.contains(&(
        running,
        ace_service::AnalysisState::Running,
        vec!["Alpha".to_owned(), "beta".to_owned()]
    )));
    assert!(states.contains(&(false_positive, ace_service::AnalysisState::Complete, vec![])));
    assert!(bravo.still_analyzing());
    assert_eq!(bravo.alert_tags, ["Alpha", "beta"]);
    let alpha = service
        .event(&reader, EventRef::Id(a))
        .await
        .expect("reads");
    assert!(!alpha.still_analyzing());

    // the filters' choices: each table by value, the owners of events, malware, campaigns and tags
    let choices = service.event_choices(&reader).await.expect("reads");
    let values = |v: &[ace_service::EventValue]| -> Vec<String> {
        v.iter().map(|v| v.value.clone()).collect()
    };
    assert_eq!(values(&choices.statuses), ["CLOSED", "IGNORE", "OPEN"]);
    assert_eq!(values(&choices.risk_levels), ["0", "1", "2", "3"]);
    assert_eq!(choices.types.len(), 9);
    assert_eq!(choices.vectors.len(), 9);
    assert_eq!(choices.prevention_tools.len(), 9);
    assert_eq!(
        choices.owners.iter().map(|o| o.id.0).collect::<Vec<_>>(),
        [owner],
        "only users who own an event"
    );
    assert_eq!(values(&choices.malware), ["Emotet"]);
    assert_eq!(values(&choices.campaigns), ["APT-x"]);
    assert_eq!(choices.tags, ["kit", "other"]);

    // someone with no event permission learns nothing
    let outsider = no_events(db).await;
    for result in [
        service
            .event_list(&outsider, &EventQuery::default(), None, 10)
            .await
            .map(|_| ()),
        service.event_choices(&outsider).await.map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(ServiceError::PermissionDenied { ref permission, .. })
                if permission.to_string() == "event:read"
        ));
    }
}

/// An event's disposition by the site's ranks, in the event list's query as in Rust: the overlay puts IGNORE
/// above DAMAGE, and a site's own ties with DAMAGE, which the name decides.
#[tokio::test]
async fn the_event_list_rolls_up_by_the_sites_ranks() {
    use ace_service::{EventFilters, EventQuery, EventSort};
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let overlay = ace_sdk::Overlay::from_yaml(
        "dispositions:\n  IGNORE: {rank: 500}\n  BREACH: {rank: 160, css: danger}\n",
    )
    .expect("parses");
    let service = service(db)
        .with_dispositions(ace_service::Dispositions::configured(&overlay).expect("good"));
    let reader = admin(db).await;
    let mut alerts = Vec::new();
    for disposition in ["DAMAGE", "IGNORE", "DAMAGE", "BREACH", "FALSE_POSITIVE"] {
        let root = alert(db).await;
        set_disposition_row(db, root, Some(disposition)).await;
        alerts.push(root);
    }
    let ignored = event_with(db, "ignored", &alerts[0..2]).await;
    let tied = event_with(db, "tied", &alerts[2..4]).await;
    let false_positive = event_with(db, "fp", &alerts[4..5]).await;
    let listed = |filters: EventFilters, sort: EventSort| {
        let query = EventQuery {
            filters,
            sort,
            descending: true,
        };
        let (service, reader) = (&service, &reader);
        async move {
            service
                .event_list(reader, &query, None, 10)
                .await
                .expect("lists")
                .events
                .into_iter()
                .map(|event| (event.id, event.disposition))
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        listed(EventFilters::default(), EventSort::Disposition).await,
        [
            (ignored, "IGNORE".to_owned()),
            (tied, "BREACH".to_owned()),
            (false_positive, "FALSE_POSITIVE".to_owned()),
        ]
    );
    for (wanted, expected) in [
        ("IGNORE", vec![ignored]),
        ("BREACH", vec![tied]),
        ("DAMAGE", vec![]),
    ] {
        let found = listed(
            EventFilters {
                dispositions: vec![wanted.to_owned()],
                ..EventFilters::default()
            },
            EventSort::Disposition,
        )
        .await;
        assert_eq!(
            found.into_iter().map(|(id, _)| id).collect::<Vec<_>>(),
            expected,
            "{wanted}"
        );
    }
    let one = service
        .event(&reader, ace_service::EventRef::Id(tied))
        .await
        .expect("reads");
    assert_eq!(one.disposition, "BREACH");
}

#[test]
fn an_event_rolls_its_alerts_dispositions_up_as_ace3_does() {
    let ace3 = ace_service::Dispositions::ace3();
    let rolled_up = |alerts: &[Option<&str>]| ace3.rolled_up(alerts.iter().copied());
    assert_eq!(rolled_up(&[]), "DELIVERY", "no alerts");
    assert_eq!(rolled_up(&[None, Some("OPEN")]), "OPEN");
    assert_eq!(rolled_up(&[Some("IGNORE")]), "IGNORE");
    assert_eq!(
        rolled_up(&[Some("DAMAGE"), Some("FALSE_POSITIVE"), None]),
        "DAMAGE"
    );
    assert_eq!(
        rolled_up(&[Some("GRAYWARE"), Some("SIMULATED"), Some("REVIEWED")]),
        "GRAYWARE"
    );
    assert_eq!(rolled_up(&[Some("SITE_OWN")]), "OPEN", "no rank never wins");
    assert_eq!(rolled_up(&[Some("SITE_OWN"), Some("IGNORE")]), "IGNORE");
    // the site's ranks: IGNORE above DAMAGE, a disposition of its own, and a tie, which the name decides
    let site = ace_service::Dispositions::configured(
        &ace_sdk::Overlay::from_yaml(
            "dispositions:\n  IGNORE: {rank: 500}\n  SITE_OWN: {rank: 160, css: dark}\n",
        )
        .expect("parses"),
    )
    .expect("good");
    let rolled_up = |alerts: &[Option<&str>]| site.rolled_up(alerts.iter().copied());
    assert_eq!(rolled_up(&[Some("DAMAGE"), Some("IGNORE")]), "IGNORE");
    assert_eq!(rolled_up(&[Some("SITE_OWN"), Some("REVIEWED")]), "SITE_OWN");
    assert_eq!(rolled_up(&[Some("SITE_OWN"), Some("DAMAGE")]), "DAMAGE");
    assert_eq!(rolled_up(&[Some("DAMAGE"), Some("SITE_OWN")]), "DAMAGE");
}

#[test]
fn an_event_is_named_by_its_id_or_its_uuid() {
    assert_eq!(EventRef::parse("42").expect("an id"), EventRef::Id(42));
    let uuid = Uuid::from_u128(7);
    assert_eq!(
        EventRef::parse(&uuid.to_string()).expect("a uuid"),
        EventRef::Uuid(uuid)
    );
    // ace3's warning: a uuid starting with digits isn't an id
    assert!(matches!(
        EventRef::parse("443c2e1a-719b-4f5d"),
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        EventRef::parse("99999999999999999999"),
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        EventRef::parse(""),
        Err(ServiceError::InvalidRequest(_))
    ));
}

/// A threat type's name is 1 to 256 characters, not all whitespace, with no control characters, when
/// it's made and when it's renamed, and a refused one writes nothing.
#[tokio::test]
async fn a_threat_type_name_is_checked() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let longest = "x".repeat(ace_service::MAX_THREAT_TYPE_CHARS);
    let made = service
        .create_threat_type(&actor, &longest)
        .await
        .expect("the longest fits");
    let rows = audit_rows(db).await.len();
    for bad in [
        "",
        "  ",
        "a\nb",
        "a\0b",
        &"x".repeat(ace_service::MAX_THREAT_TYPE_CHARS + 1),
    ] {
        assert!(
            matches!(
                service.create_threat_type(&actor, bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
        assert!(
            matches!(
                service.rename_threat_type(&actor, made.id, bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }
    assert_eq!(audit_rows(db).await.len(), rows);
}

/// The edit that changes nothing about an event as it is now.
pub(crate) async fn edit_of(db: &Db, event: &ace_service::Event) -> EventEdit {
    let campaign = match &event.campaign {
        Some(name) => CampaignChoice::Existing(
            sqlx::query_scalar("SELECT id FROM events.campaigns WHERE name = $1")
                .bind(name)
                .fetch_one(db.pool())
                .await
                .expect("its campaign"),
        ),
        None => CampaignChoice::None,
    };
    EventEdit {
        version: event.edit_version(),
        name: event.name.clone(),
        status: event.status.clone(),
        owner: event.owner.as_ref().map(|owner| owner.id),
        remediation: event.remediation.clone(),
        kind: event.kind.clone(),
        vector: event.vector.clone(),
        risk_level: event.risk_level.clone(),
        prevention_tool: event.prevention_tool.clone(),
        comment: event.comment.clone(),
        campaign,
        times: EventTimes::default(),
        malware: event
            .malware
            .iter()
            .map(|m| MalwareChoice::Existing(m.id))
            .collect(),
    }
}

/// Every row an edit could make or change, whole: campaigns, malware, their threats, the event's malware
/// and tags.
async fn edit_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'campaign ' || row_to_json(c)::text FROM events.campaigns c
         UNION ALL SELECT 'malware ' || row_to_json(m)::text FROM events.malware m
         UNION ALL SELECT 'threat ' || row_to_json(t)::text FROM events.malware_threats t
         UNION ALL SELECT 'event malware ' || row_to_json(em)::text FROM events.event_malware em
         UNION ALL SELECT 'tag ' || row_to_json(g)::text FROM events.event_tags g
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

pub(crate) async fn edit_event_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let id = event_with(db, "<b>edit</b>", &[]).await;
    sqlx::query("UPDATE events.events SET event_time = '2026-01-01T00:00:00Z' WHERE id = $1")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("sets a time");
    let kept = malware_named(db, "Kept").await;
    let (rat, ransomware) = (
        threat_type_id(db, "rat").await,
        threat_type_id(db, "ransomware").await,
    );
    let before = service
        .event(&actor, EventRef::Id(id))
        .await
        .expect("reads");
    let edit = EventEdit {
        name: "  <i>renamed</i> ".to_owned(),
        status: "IGNORE".to_owned(),
        owner: Some(actor_id(&actor)),
        remediation: "reimaged".to_owned(),
        kind: "recon".to_owned(),
        vector: "usb".to_owned(),
        risk_level: "2".to_owned(),
        prevention_tool: "edr".to_owned(),
        comment: Some("<script>why</script>".to_owned()),
        campaign: CampaignChoice::New(" APT-<x> ".to_owned()),
        times: EventTimes {
            alert_time: Some(at("2026-01-02T00:00:00Z")),
            ..EventTimes::default()
        },
        malware: vec![
            MalwareChoice::Existing(kept),
            MalwareChoice::New {
                name: "Fresh".to_owned(),
                threat_types: vec![ransomware, rat, rat],
            },
        ],
        ..edit_of(db, &before).await
    };
    let after = service
        .edit_event(&actor, EventRef::Uuid(before.uuid), &edit)
        .await
        .expect("edits");
    assert_eq!(after.name, "<i>renamed</i>", "trimmed");
    assert_eq!(after.campaign.as_deref(), Some("APT-<x>"));
    assert_eq!(after.event_time, Some(at("2026-01-01T00:00:00Z")), "kept");
    assert_eq!(after.alert_time, Some(at("2026-01-02T00:00:00Z")));
    assert_ne!(after.edit_version(), before.edit_version());
    let mut threats = vec!["ransomware".to_owned(), "rat".to_owned()];
    threats.sort();
    let mut added = [ransomware, rat];
    added.sort_unstable();
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "edit_event".to_owned(),
            target: ("event".to_owned(), id.to_string()),
            before: Some(json!({
                "name": "<b>edit</b>",
                "status": "OPEN",
                "remediation": "not remediated",
                "type": "phish",
                "vector": "corporate email",
                "risk_level": "0",
                "prevention_tool": "response team",
                "campaign": null,
                "comment": null,
                "event_time": "2026-01-01T00:00:00Z",
                "alert_time": null,
                "ownership_time": null,
                "disposition_time": null,
                "contain_time": null,
                "remediation_time": null,
                "owner": null,
                "malware": [],
            })),
            after: Some(json!({
                "name": "<i>renamed</i>",
                "status": "IGNORE",
                "remediation": "reimaged",
                "type": "recon",
                "vector": "usb",
                "risk_level": "2",
                "prevention_tool": "edr",
                "campaign": "APT-<x>",
                "comment": "<script>why</script>",
                "event_time": "2026-01-01T00:00:00Z",
                "alert_time": "2026-01-02T00:00:00Z",
                "ownership_time": null,
                "disposition_time": null,
                "contain_time": null,
                "remediation_time": null,
                "owner": Uuid::from_u128(0xAD),
                "malware": [
                    {"name": "Fresh", "threat_types": threats},
                    {"name": "Kept", "threat_types": []},
                ],
            })),
            details: json!({
                "uuid": before.uuid,
                "made_campaign": "APT-<x>",
                "made_malware": ["Fresh"],
                "added_threats": [
                    {"malware": "Fresh", "threat_type": added[0]},
                    {"malware": "Fresh", "threat_type": added[1]},
                ],
            }),
        }
    );

    // the same edit again, from the new version, changes nothing and has no row
    let rows = audit_rows(db).await.len();
    let same = EventEdit {
        version: after.edit_version(),
        ..edit_of(db, &after).await
    };
    assert_eq!(
        service
            .edit_event(&actor, EventRef::Id(id), &same)
            .await
            .expect("changes nothing"),
        after
    );
    // a refusal has no row
    assert!(matches!(
        service
            .edit_event(&no_events(db).await, EventRef::Id(id), &same)
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// ace3's rules: CLOSED only by Close Event; a closed event's times don't change; the times after an edit
/// are in order; a campaign and malware are found by name before one is made, and malware found is given
/// the types it lacks; and every value is checked. Each refusal writes nothing.
#[tokio::test]
async fn an_event_is_edited_by_ace3_s_rules() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let id = event_with(db, "rules", &[]).await;
    let read = || async {
        service
            .event(&actor, EventRef::Id(id))
            .await
            .expect("reads")
    };
    let open = read().await;
    let base = edit_of(db, &open).await;
    let refused = |result: Result<ace_service::Event, ServiceError>| match result {
        Err(error) => error,
        Ok(event) => panic!("edited: {event:?}"),
    };
    let rows = (
        audit_rows(db).await.len(),
        edit_rows(db).await,
        event_rows(db).await,
    );

    // an open event isn't given CLOSED by an edit, nor a status, type or other value that isn't one
    for edit in [
        EventEdit {
            status: "CLOSED".to_owned(),
            ..base.clone()
        },
        EventEdit {
            status: "closed".to_owned(),
            ..base.clone()
        },
        EventEdit {
            kind: "<b>nope</b>".to_owned(),
            ..base.clone()
        },
        EventEdit {
            risk_level: "9".to_owned(),
            ..base.clone()
        },
        EventEdit {
            remediation: String::new(),
            ..base.clone()
        },
        EventEdit {
            name: " ".to_owned(),
            ..base.clone()
        },
        EventEdit {
            comment: Some("x".repeat(ace_service::MAX_EVENT_COMMENT_CHARS + 1)),
            ..base.clone()
        },
        EventEdit {
            campaign: CampaignChoice::New("  ".to_owned()),
            ..base.clone()
        },
        // times out of order, the stored ones counted
        EventEdit {
            times: EventTimes {
                event_time: Some(at("2026-02-01T00:00:00Z")),
                alert_time: Some(at("2026-01-01T00:00:00Z")),
                ..EventTimes::default()
            },
            ..base.clone()
        },
        // new malware needs a name and a type, where ace3 drops it
        EventEdit {
            malware: vec![MalwareChoice::New {
                name: "no types".to_owned(),
                threat_types: Vec::new(),
            }],
            ..base.clone()
        },
        EventEdit {
            malware: vec![MalwareChoice::New {
                name: String::new(),
                threat_types: vec![1],
            }],
            ..base.clone()
        },
    ] {
        assert!(
            matches!(
                refused(service.edit_event(&actor, EventRef::Id(id), &edit).await),
                ServiceError::InvalidRequest(_)
            ),
            "{edit:?}"
        );
    }
    // what's named and isn't there is a 404, too many a 413
    let nobody = UserId(Uuid::from_u128(0x404));
    for edit in [
        EventEdit {
            owner: Some(nobody),
            ..base.clone()
        },
        EventEdit {
            campaign: CampaignChoice::Existing(i32::MAX),
            ..base.clone()
        },
        EventEdit {
            malware: vec![MalwareChoice::Existing(i32::MAX)],
            ..base.clone()
        },
        EventEdit {
            malware: vec![MalwareChoice::New {
                name: "typo".to_owned(),
                threat_types: vec![i32::MAX],
            }],
            ..base.clone()
        },
    ] {
        assert!(
            matches!(
                refused(service.edit_event(&actor, EventRef::Id(id), &edit).await),
                ServiceError::NotFound(_)
            ),
            "{edit:?}"
        );
    }
    assert!(matches!(
        refused(
            service
                .edit_event(&actor, EventRef::Id(i64::MAX), &base)
                .await
        ),
        ServiceError::NotFound(_)
    ));
    assert!(matches!(
        refused(
            service
                .edit_event(
                    &actor,
                    EventRef::Id(id),
                    &EventEdit {
                        malware: vec![
                            MalwareChoice::Existing(1);
                            ace_service::MAX_EDIT_MALWARE + 1
                        ],
                        ..base.clone()
                    },
                )
                .await
        ),
        ServiceError::TooLarge(_)
    ));
    // a disabled user isn't given the event
    let disabled = UserId(Uuid::from_u128(0xD15));
    exists(db, &Holder::User(disabled)).await;
    sqlx::query("UPDATE service.users SET enabled = false WHERE id = $1")
        .bind(disabled.0)
        .execute(db.pool())
        .await
        .expect("disables");
    assert!(matches!(
        refused(
            service
                .edit_event(
                    &actor,
                    EventRef::Id(id),
                    &EventEdit {
                        owner: Some(disabled),
                        ..base.clone()
                    },
                )
                .await
        ),
        ServiceError::InvalidRequest(_)
    ));
    // a name another event has on its day
    event_with(db, "taken", &[]).await;
    assert!(matches!(
        refused(
            service
                .edit_event(
                    &actor,
                    EventRef::Id(id),
                    &EventEdit {
                        name: "taken".to_owned(),
                        ..base.clone()
                    },
                )
                .await
        ),
        ServiceError::Conflict(_)
    ));
    let mut rows_after = (
        audit_rows(db).await.len(),
        edit_rows(db).await,
        event_rows(db).await,
    );
    // only the event made for the name
    rows_after.2.retain(|row| !row.contains("\"taken\""));
    assert_eq!(rows_after, rows, "no refusal wrote anything");

    // a campaign and malware by name: found if they're there, and malware found gains the types it lacks
    let emotet = malware_named(db, "Emotet").await;
    let (rat, wiper) = (
        threat_type_id(db, "rat").await,
        threat_type_id(db, "wiper").await,
    );
    sqlx::query("INSERT INTO events.malware_threats VALUES ($1, $2)")
        .bind(emotet)
        .bind(rat)
        .execute(db.pool())
        .await
        .expect("a threat");
    sqlx::query("INSERT INTO events.campaigns (name) VALUES ('APT-x')")
        .execute(db.pool())
        .await
        .expect("a campaign");
    let edited = service
        .edit_event(
            &actor,
            EventRef::Id(id),
            &EventEdit {
                campaign: CampaignChoice::New("APT-x".to_owned()),
                malware: vec![MalwareChoice::New {
                    name: "Emotet".to_owned(),
                    threat_types: vec![rat, wiper],
                }],
                times: EventTimes {
                    event_time: Some(at("2026-01-01T00:00:00Z")),
                    alert_time: Some(at("2026-01-01T00:00:00Z")),
                    ..EventTimes::default()
                },
                ..base.clone()
            },
        )
        .await
        .expect("edits: two equal times are in order, as ace3's sort has it");
    assert_eq!(edited.campaign.as_deref(), Some("APT-x"));
    assert_eq!(edited.malware.len(), 1);
    assert_eq!(edited.malware[0].id, emotet);
    assert_eq!(edited.malware[0].threat_types, ["rat", "wiper"]);
    assert_eq!(
        sqlx_count(db, "SELECT count(*) FROM events.campaigns").await,
        1,
        "found, not made"
    );
    let details = last_audit(db).await.details;
    assert_eq!(
        details,
        json!({
            "uuid": edited.uuid,
            "made_campaign": null,
            "made_malware": [],
            "added_threats": [{"malware": "Emotet", "threat_type": wiper}],
        })
    );

    // an edit is drawn from a version: one the event has left is a conflict, and writes nothing
    assert!(matches!(
        refused(service.edit_event(&actor, EventRef::Id(id), &base).await),
        ServiceError::Conflict(_)
    ));
    // adding an alert or a tag doesn't change the version
    let version = edited.edit_version();
    service
        .add_event_tags(&actor, EventRef::Id(id), &["kit".to_owned()])
        .await
        .expect("tags");
    let root = alert_at(db, "2026-01-01T00:00:00Z").await;
    service
        .add_to_event(&actor, &EventChoice::Existing(EventRef::Id(id)), &[root])
        .await
        .expect("adds");
    assert_eq!(read().await.edit_version(), version);

    // taking malware and the campaign off
    let cleared = service
        .edit_event(
            &actor,
            EventRef::Id(id),
            &EventEdit {
                campaign: CampaignChoice::None,
                malware: Vec::new(),
                ..edit_of(db, &read().await).await
            },
        )
        .await
        .expect("edits");
    assert_eq!(cleared.campaign, None);
    assert!(cleared.malware.is_empty());
    assert_eq!(
        sqlx_count(
            db,
            "SELECT count(*) FROM events.malware WHERE name = 'Emotet'"
        )
        .await,
        1,
        "the malware stays, only the event's mapping goes"
    );

    // a closed event: its times don't change, it keeps CLOSED or is reopened
    let closed = service
        .set_event_status(&actor, EventRef::Id(id), "CLOSED")
        .await
        .expect("closes");
    let kept = service
        .edit_event(
            &actor,
            EventRef::Id(id),
            &EventEdit {
                comment: Some("after the fact".to_owned()),
                times: EventTimes {
                    // out of order too, and ignored, as ace3 ignores a closed event's times
                    event_time: Some(at("2027-01-01T00:00:00Z")),
                    contain_time: Some(at("2020-01-01T00:00:00Z")),
                    ..EventTimes::default()
                },
                ..edit_of(db, &closed).await
            },
        )
        .await
        .expect("edits a closed event");
    assert_eq!(kept.status, "CLOSED");
    assert_eq!(kept.comment.as_deref(), Some("after the fact"));
    assert_eq!(kept.event_time, closed.event_time);
    assert_eq!(kept.contain_time, None);
    let reopened = service
        .edit_event(
            &actor,
            EventRef::Id(id),
            &EventEdit {
                status: "OPEN".to_owned(),
                times: EventTimes {
                    contain_time: Some(at("2027-01-01T00:00:00Z")),
                    ..EventTimes::default()
                },
                ..edit_of(db, &kept).await
            },
        )
        .await
        .expect("reopens");
    assert_eq!(reopened.status, "OPEN");
    assert_eq!(
        reopened.contain_time, None,
        "the status before the edit decides, as in ace3"
    );
}

/// Two analysts saving one event's edit at once, from the version they both opened: the event's lock
/// lets one through and the other gets a conflict, where ace3's last save wins and undoes the first's.
/// Two making one new campaign and one new malware at once in different events both get the one made.
#[tokio::test]
async fn two_edits_at_once_one_saves_and_the_other_is_told() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    for round in 0..4 {
        let id = event_with(db, &format!("contested {round}"), &[]).await;
        let opened = service
            .event(&actor, EventRef::Id(id))
            .await
            .expect("reads");
        let base = edit_of(db, &opened).await;
        let saves = ["first", "second"].map(|comment| {
            let (service, actor) = (service.clone(), actor.clone());
            let edit = EventEdit {
                comment: Some(comment.to_owned()),
                ..base.clone()
            };
            tokio::spawn(async move { service.edit_event(&actor, EventRef::Id(id), &edit).await })
        });
        let mut saved = Vec::new();
        let mut told = 0;
        for save in saves {
            match save.await.expect("runs") {
                Ok(event) => saved.push(event.comment),
                Err(ServiceError::Conflict(_)) => told += 1,
                Err(error) => panic!("{error}"),
            }
        }
        assert_eq!((saved.len(), told), (1, 1), "round {round}");
        let now = service
            .event(&actor, EventRef::Id(id))
            .await
            .expect("reads");
        assert_eq!(now.comment, saved[0]);
    }

    let mut ids = Vec::new();
    for n in 0..6 {
        ids.push(event_with(db, &format!("shared {n}"), &[]).await);
    }
    let rat = threat_type_id(db, "rat").await;
    let mut edits = Vec::new();
    for id in &ids {
        let event = service
            .event(&actor, EventRef::Id(*id))
            .await
            .expect("reads");
        edits.push((
            *id,
            EventEdit {
                campaign: CampaignChoice::New("APT-shared".to_owned()),
                malware: vec![MalwareChoice::New {
                    name: "Shared".to_owned(),
                    threat_types: vec![rat],
                }],
                ..edit_of(db, &event).await
            },
        ));
    }
    let writes: Vec<_> = edits
        .into_iter()
        .map(|(id, edit)| {
            let (service, actor) = (service.clone(), actor.clone());
            tokio::spawn(async move { service.edit_event(&actor, EventRef::Id(id), &edit).await })
        })
        .collect();
    for write in writes {
        let event = write.await.expect("runs").expect("edits");
        assert_eq!(event.campaign.as_deref(), Some("APT-shared"));
        assert_eq!(event.malware[0].threat_types, ["rat"]);
    }
    assert_eq!(
        sqlx_count(
            db,
            "SELECT count(*) FROM events.campaigns WHERE name = 'APT-shared'"
        )
        .await,
        1
    );
    assert_eq!(
        sqlx_count(
            db,
            "SELECT count(*) FROM events.malware WHERE name = 'Shared'"
        )
        .await,
        1
    );
    let made: Vec<Value> = audit_rows(db)
        .await
        .into_iter()
        .filter(|row| row.action == "edit_event")
        .filter_map(|row| row.details.get("made_campaign").cloned())
        .filter(|made| !made.is_null())
        .collect();
    assert_eq!(made, [json!("APT-shared")], "one edit made it");
}

pub(crate) async fn remove_alerts_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (one, two, other) = (alert(db).await, alert(db).await, alert(db).await);
    let id = event_with(db, "<b>remove</b>", &[one, two]).await;
    let removed = service
        .remove_alerts(&actor, EventRef::Id(id), &[two, other, two])
        .await
        .expect("removes");
    assert_eq!(removed.removed, [two]);
    assert_eq!(removed.not_in, [other]);
    assert_eq!(in_event(db, id).await, BTreeSet::from([one]));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "remove_alerts".to_owned(),
            target: ("event".to_owned(), id.to_string()),
            before: Some(json!({"alerts": [two]})),
            after: None,
            details: json!({"uuid": removed.event.uuid, "name": "<b>remove</b>"}),
        }
    );
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.roots WHERE id = $1")
        .bind(two)
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(still, 1, "the alert stays, only its mapping goes");

    // none in it, too many, no such event and a refusal have no row
    let rows = audit_rows(db).await.len();
    let none = service
        .remove_alerts(&actor, EventRef::Id(id), &[other])
        .await
        .expect("removes nothing");
    assert!(none.removed.is_empty());
    assert!(matches!(
        service
            .remove_alerts(
                &actor,
                EventRef::Id(id),
                &vec![one; ace_service::MAX_EVENT_ALERTS + 1]
            )
            .await,
        Err(ServiceError::TooLarge(_))
    ));
    assert!(matches!(
        service
            .remove_alerts(&actor, EventRef::Id(i64::MAX), &[one])
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .remove_alerts(&no_events(db).await, EventRef::Id(id), &[one])
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    assert_eq!(in_event(db, id).await, BTreeSet::from([one]));
    row.action
}

pub(crate) async fn add_event_tags_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let id = event_with(db, "<b>tags</b>", &[]).await;
    let tags = |list: &[&str]| list.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
    service
        .add_event_tags(&actor, EventRef::Id(id), &tags(&["old"]))
        .await
        .expect("tags");
    let event = service
        .add_event_tags(
            &actor,
            EventRef::Id(id),
            &tags(&["<b>new</b>", "old", "<b>new</b>", "Kit"]),
        )
        .await
        .expect("tags");
    assert_eq!(event.tags, ["<b>new</b>", "Kit", "old"]);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_event_tags".to_owned(),
            target: ("event".to_owned(), id.to_string()),
            before: None,
            after: Some(json!({"tags": ["<b>new</b>", "Kit"]})),
            details: json!({"uuid": event.uuid, "name": "<b>tags</b>"}),
        }
    );

    // tags it has, tags that aren't, none, too many, no such event and a refusal have no row
    let rows = audit_rows(db).await.len();
    service
        .add_event_tags(&actor, EventRef::Id(id), &tags(&["old", "Kit"]))
        .await
        .expect("changes nothing");
    for bad in [
        tags(&[]),
        tags(&["two words"]),
        tags(&["tab\there"]),
        tags(&["nul\0"]),
        tags(&[""]),
        vec!["x".repeat(ace_service::MAX_EVENT_TAG_CHARS + 1)],
    ] {
        assert!(
            matches!(
                service.add_event_tags(&actor, EventRef::Id(id), &bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        service
            .add_event_tags(
                &actor,
                EventRef::Id(id),
                &vec!["t".to_owned(); ace_service::MAX_EVENT_TAGS + 1]
            )
            .await,
        Err(ServiceError::TooLarge(_))
    ));
    assert!(matches!(
        service
            .add_event_tags(&actor, EventRef::Id(i64::MAX), &tags(&["x"]))
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .add_event_tags(&no_events(db).await, EventRef::Id(id), &tags(&["x"]))
            .await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:write"
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// The edit form's lists: each reference table by value, the campaigns and malware with its threat
/// types, the threat types, and the enabled users only; under event:read.
#[tokio::test]
async fn an_edit_s_choices_are_ace3_s_lists() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let emotet = malware_named(db, "Emotet").await;
    sqlx::query("INSERT INTO events.malware_threats VALUES ($1, $2)")
        .bind(emotet)
        .bind(threat_type_id(db, "rat").await)
        .execute(db.pool())
        .await
        .expect("a threat");
    malware_named(db, "Alpha").await;
    let disabled = UserId(Uuid::from_u128(0xD15));
    exists(db, &Holder::User(disabled)).await;
    sqlx::query("UPDATE service.users SET enabled = false WHERE id = $1")
        .bind(disabled.0)
        .execute(db.pool())
        .await
        .expect("disables");
    let choices = service.event_edit_choices(&actor).await.expect("reads");
    let values =
        |list: &[ace_service::EventValue]| list.iter().map(|v| v.value.clone()).collect::<Vec<_>>();
    assert_eq!(values(&choices.statuses), ["CLOSED", "IGNORE", "OPEN"]);
    assert_eq!(values(&choices.risk_levels), ["0", "1", "2", "3"]);
    assert_eq!(choices.remediations.len(), 10);
    assert_eq!(choices.threat_types.len(), 13);
    assert_eq!(
        choices
            .malware
            .iter()
            .map(|m| (m.name.as_str(), m.threat_types.clone()))
            .collect::<Vec<_>>(),
        [("Alpha", vec![]), ("Emotet", vec!["rat".to_owned()])]
    );
    assert_eq!(
        choices.users.iter().map(|u| u.id).collect::<Vec<_>>(),
        [actor_id(&actor)],
        "enabled users only"
    );
    assert!(matches!(
        service.event_edit_choices(&no_events(db).await).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "event:read"
    ));
}

async fn sqlx_count(db: &Db, query: &'static str) -> i64 {
    sqlx::query_scalar(query)
        .fetch_one(db.pool())
        .await
        .expect("counts")
}
