//! Alert comments (PLAN.md 5.15). ace3 `c55f15a2`'s cases, and where each is here:
//!
//! - `tests/app/analysis/views/edit/test_comment.py` (13): `test_add_comment_success`,
//!   `test_add_comment_multiple_uuids` and `test_add_comment_normalizes_line_breaks` are
//!   `add_alert_comment_records_its_row` and `a_comment_goes_on_each_alert_named`;
//!   `test_add_comment_empty_comment` is `a_comment_the_service_wont_take_changes_nothing`;
//!   `test_delete_comment_success`, `test_delete_comment_nonexistent_comment` and
//!   `test_delete_comment_wrong_user` are `delete_alert_comment_records_its_row` and
//!   `only_its_author_edits_or_deletes_a_comment`; the form's cases
//!   (`test_add_comment_missing_form_fields`, `test_add_comment_invalid_redirect`,
//!   `test_add_comment_manage_redirect`, `test_delete_comment_missing_comment_id`) are `ace-gui`'s
//!   `alert_comments_are_added_edited_and_deleted_from_the_alert_page` and
//!   `the_lists_bulk_add_comment_comments_on_the_ticked_alerts`;
//!   `test_comment_add_and_delete_rotate_alert_version` has none, since an ace-rs alert has no version
//!   (`ace_service`'s `alert_comments` docs), and is `a_comment_change_asks_for_its_alerts_search_documents_again`
//!   for what the version is for: the change reaching what reads the alert.
//! - `tests/aceapi_v2/alerts/test_router.py`'s `TestUpdateAlertComment` (10): `test_update_comment`,
//!   `test_unchanged_comment_is_not_a_change`, `test_line_endings_alone_are_not_a_change`,
//!   `test_edit_is_stored_with_lf_line_breaks`, `test_author_only`, `test_comment_on_another_alert`
//!   and `test_unknown_comment` are `edit_alert_comment_records_its_row` and
//!   `only_its_author_edits_or_deletes_a_comment`; `test_requires_auth`, `test_requires_alert_write`,
//!   `test_invalid_uuid` and `test_empty_comment_rejected` are `ace-api`'s
//!   `an_alerts_comment_is_edited_by_its_author`. `test_download_includes_comments` has none: ace-rs
//!   has no download of a whole alert.
//! - `tests/aceapi_v2/alerts/test_list.py`'s `test_comments_oldest_first` is
//!   `an_alerts_reads_carry_its_comments_oldest_first`, and `test_csv_puts_each_comment_on_its_own_line`
//!   `ace-api`'s `an_alerts_comment_is_edited_by_its_author`.
//! - `tests/aceapi_ai/test_export.py`'s `test_alert_comments_are_not_exported` is
//!   `the_ai_apis_reads_carry_no_comments`.
//! - `tests/saq/database/util/test_alert.py`'s `test_set_dispositions_normalizes_comment`, and
//!   `tests/app/analysis/views/edit/test_disposition.py`'s `test_set_disposition_empty_comment_stripped`
//!   and `test_set_disposition_special_characters_in_comment`, are
//!   `a_disposition_with_a_comment_adds_it_to_the_alert`; the review's comment
//!   (`test_set_disposition_reviews_normalizes_comment` and the bulk review's) has no counterpart, since
//!   no step ports Review Disposition (PLAN.md 5.10).
//! - `tests/app/analysis/views/test_index.py`'s `test_index_marks_edited_comments`,
//!   `tests/app/events/test_index.py`'s `test_event_page_shows_alerts_and_comments_without_loading_them`
//!   and `test_manage.py`'s `test_manage_event_details_shows_alert_comments`, and
//!   `tests/app/events/test_bulk.py`'s `test_bulk_add_comment_success`,
//!   `test_bulk_add_comment_normalizes_line_breaks` and `test_bulk_add_comment_empty_rejected`, are
//!   `ace-gui`'s, with `alert_comments` here for the event page's read.
//! - `tests/saq/search/test_documents.py`'s `test_comment_documents_skip_empty` is `ace-search`'s
//!   documents test, which now reads the comments from their table.
use crate::common::*;
use ace_service::{AlertComment, MAX_COMMENTED_ALERTS, MAX_SHOWN_COMMENTS};

/// A user with `alert:write`, as the actor `user` makes them.
async fn writer(db: &Db, id: u128) -> Actor {
    let id = UserId(Uuid::from_u128(id));
    grant(db, &Holder::User(id), "alert", "write", Effect::Allow).await;
    grant(db, &Holder::User(id), "alert", "read", Effect::Allow).await;
    user(id)
}

/// The comments the alert's own read gives.
async fn comments_on(db: &Db, root: Uuid) -> Vec<AlertComment> {
    service(db)
        .alert(&admin(db).await, root)
        .await
        .expect("reads")
        .summary
        .comments
        .expect("read")
}

pub(crate) async fn add_alert_comment_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let first = an_alert(db).await;
    let second = an_alert(db).await;
    let added = service(db)
        .add_alert_comment(&actor, &[first, second], "  <b>phish</b>\r\nreported\r\n")
        .await
        .expect("comments");
    assert!(added.not_alerts.is_empty());
    let ids: Vec<i64> = added.added.iter().map(|(_, id)| *id).collect();
    assert_eq!(
        added
            .added
            .iter()
            .map(|(root, _)| *root)
            .collect::<Vec<_>>(),
        [first, second]
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "add_alert_comment".to_owned(),
            target: (
                "alert_comments".to_owned(),
                format!("{},{}", ids[0], ids[1])
            ),
            before: None,
            after: Some(json!({
                "alerts": [first, second],
                "author": Uuid::from_u128(0xAD),
                // stored with its line breaks normalized, and otherwise as it was sent
                "comment": "<b>phish</b>\nreported",
            })),
            details: json!({}),
        }
    );

    // one that's no alert is left out and said
    let not_alert = alert(db).await;
    let added = service(db)
        .add_alert_comment(&actor, &[first, not_alert], "again")
        .await
        .expect("comments");
    assert_eq!(added.not_alerts, [not_alert]);
    let row = last_audit(db).await;
    assert_eq!(row.details, json!({"not_alerts": [not_alert]}));
    row.action
}

pub(crate) async fn edit_alert_comment_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let root = an_alert(db).await;
    let added = service(db)
        .add_alert_comment(&actor, &[root], "first\r\nthought")
        .await
        .expect("comments");
    let id = added.added[0].1;
    let before = comments_on(db, root).await.remove(0);
    assert_eq!(before.edited_at, None);
    let edited = service(db)
        .edit_alert_comment(&actor, root, id, "  second\r\nthought\n")
        .await
        .expect("edits");
    assert_eq!(edited.comment, "second\nthought");
    // the edit is timed, and the comment keeps the time it was made
    assert!(edited.edited_at.is_some_and(|at| at >= before.created_at));
    assert_eq!(edited.created_at, before.created_at);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "edit_alert_comment".to_owned(),
            target: ("alert_comment".to_owned(), id.to_string()),
            before: Some(json!({"comment": "first\nthought"})),
            after: Some(json!({"comment": "second\nthought"})),
            details: json!({"alert": root, "author": Uuid::from_u128(0xAD)}),
        }
    );
    row.action
}

pub(crate) async fn delete_alert_comment_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let root = an_alert(db).await;
    let added = service(db)
        .add_alert_comment(&actor, &[root], "to go")
        .await
        .expect("comments");
    let id = added.added[0].1;
    let made = comments_on(db, root).await.remove(0);
    service(db)
        .delete_alert_comment(&actor, root, id)
        .await
        .expect("deletes");
    assert!(comments_on(db, root).await.is_empty());
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "delete_alert_comment".to_owned(),
            target: ("alert_comment".to_owned(), id.to_string()),
            before: Some(json!({
                "alert": root,
                "author": Uuid::from_u128(0xAD),
                "comment": "to go",
                "created_by": boss_json(),
                "created_at": made.created_at,
                "edited_at": null,
            })),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

// The audit suite shares a database full of unindexed alerts. Seed the
// reference directly so revocation can run before the backfill finishes.
pub(crate) async fn seed_pin(db: &Db, comment: i64) {
    sqlx::query(
        "INSERT INTO analysis.activity_pins
             (comment_id,author_id,revision,disposition,rule,version,anchors,attributes,expires_at)
         SELECT id,author_id,created_at,'FALSE_POSITIVE','scheduled-upload',1,'{}','{}',
             created_at + interval '168 hours'
         FROM analysis.alert_comments WHERE id = $1",
    )
    .bind(comment)
    .execute(db.pool())
    .await
    .unwrap();
}

pub(crate) async fn revoke_activity_pin_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let root = an_alert(db).await;
    let service = service(db);
    let id = before_the_audit_breaks(&service, &actor, root).await;
    seed_pin(db, id).await;
    let expires = comments_on(db, root).await[0].created_at + chrono::TimeDelta::days(7);
    service.revoke_activity_pin(&actor, id).await.unwrap();
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "revoke_activity_pin".to_owned(),
            target: ("alert_comment".to_owned(), id.to_string()),
            before: Some(json!({"comment_id":id,"version":1,"expires_at":expires})),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

/// A comment on `root` for the audit's failure to leave alone.
pub(crate) async fn before_the_audit_breaks(service: &Service, actor: &Actor, root: Uuid) -> i64 {
    service
        .add_alert_comment(actor, &[root], "before")
        .await
        .expect("comments")
        .added[0]
        .1
}

/// Each write here with the audit broken, which `every_write_fails_when_its_audit_fails` checks
/// failed and left the comments as they were. A disposition's comment fails with its disposition, there.
pub(crate) async fn attempts_with_the_audit_broken(
    service: &Service,
    actor: &Actor,
    root: Uuid,
    comment: i64,
) -> Vec<(&'static str, ServiceError)> {
    vec![
        (
            "add_alert_comment",
            service
                .add_alert_comment(actor, &[root], "after")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "edit_alert_comment",
            service
                .edit_alert_comment(actor, root, comment, "after")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "revoke_activity_pin",
            service
                .revoke_activity_pin(actor, comment)
                .await
                .expect_err("refused"),
        ),
        (
            "delete_alert_comment",
            service
                .delete_alert_comment(actor, root, comment)
                .await
                .expect_err("refused"),
        ),
    ]
}

/// ace3's `test_add_comment_multiple_uuids`: one comment, a row on each alert, each alert's in order;
/// an id named twice gets one.
#[tokio::test]
async fn a_comment_goes_on_each_alert_named() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alice = writer(db, 0xA11CE).await;
    let alerts = [an_alert(db).await, an_alert(db).await, an_alert(db).await];
    let added = service(db)
        .add_alert_comment(
            &alice,
            &[alerts[0], alerts[1], alerts[2], alerts[0]],
            "Multi",
        )
        .await
        .expect("comments");
    assert_eq!(added.added.len(), 3);
    for root in alerts {
        let comments = comments_on(db, root).await;
        assert_eq!(comments.len(), 1, "{root}");
        assert_eq!(comments[0].comment, "Multi");
        assert_eq!(
            comments[0].author_name(),
            format!("u{}", Uuid::from_u128(0xA11CE).simple())
        );
        assert!(comments[0].is_by(&alice));
    }
    // the key of a user writes as that user, as ace3 records a key's user
    let key_id = ApiKeyId(Uuid::from_u128(0x4E1));
    exists(db, &Holder::ApiKey(key_id)).await;
    for permission in ["write", "read"] {
        grant(
            db,
            &Holder::ApiKey(key_id),
            "alert",
            permission,
            Effect::Allow,
        )
        .await;
    }
    let as_key = key(key_id, Some(UserId(Uuid::from_u128(0xA11CE))));
    service(db)
        .add_alert_comment(&as_key, &[alerts[0]], "from a script")
        .await
        .expect("comments");
    let comments = comments_on(db, alerts[0]).await;
    assert_eq!(
        comments[1].author.as_ref().map(|a| a.id),
        Some(UserId(Uuid::from_u128(0xA11CE)))
    );
    assert_eq!(comments[1].created_by.kind, "api_key");
    assert!(comments[1].is_by(&alice) && comments[1].is_by(&as_key));
}

/// ace3's `test_add_comment_empty_comment`, and what ace3 takes that this doesn't: a refusal, an empty
/// or oversized comment, none or too many alerts, no alert at all, and a writer that isn't a person
/// change nothing and have no row.
#[tokio::test]
async fn a_comment_the_service_wont_take_changes_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let root = an_alert(db).await;
    let actor = admin(db).await;
    let reader = UserId(Uuid::from_u128(0xC0));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    let rows = audit_rows(db).await.len();
    assert!(matches!(
        service(db).add_alert_comment(&user(reader), &[root], "x").await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "alert:write"
    ));
    for bad in ["", "   ", " \r\n\t", "nul\0"] {
        assert!(
            matches!(
                service(db).add_alert_comment(&actor, &[root], bad).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{bad:?}"
        );
    }
    let long = "x".repeat(ace_service::MAX_COMMENT_CHARS + 1);
    assert!(matches!(
        service(db).add_alert_comment(&actor, &[root], &long).await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert!(matches!(
        service(db).add_alert_comment(&actor, &[], "x").await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let many: Vec<Uuid> = (0..=MAX_COMMENTED_ALERTS as u128)
        .map(Uuid::from_u128)
        .collect();
    assert!(matches!(
        service(db).add_alert_comment(&actor, &many, "x").await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let not_alert = alert(db).await;
    assert!(matches!(
        service(db)
            .add_alert_comment(&actor, &[not_alert], "x")
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service(db)
            .add_alert_comment(&actor, &[not_alert, Uuid::from_u128(9)], "x")
            .await,
        Err(ServiceError::NotFound(_))
    ));
    // a key nobody owns, and one of ACE's components, have no person to be the author
    let key_id = ApiKeyId(Uuid::from_u128(0x4E2));
    exists(db, &Holder::ApiKey(key_id)).await;
    grant(db, &Holder::ApiKey(key_id), "alert", "write", Effect::Allow).await;
    let scheduler = Holder::Component(Component::new("scheduler").expect("valid"));
    grant(db, &scheduler, "alert", "write", Effect::Allow).await;
    let rows_before = audit_rows(db).await.len();
    for nobody in [key(key_id, None), component("scheduler")] {
        assert!(
            matches!(
                service(db).add_alert_comment(&nobody, &[root], "x").await,
                Err(ServiceError::Forbidden(_))
            ),
            "{nobody}"
        );
    }
    assert_eq!(audit_rows(db).await.len(), rows_before);
    assert!(comments_on(db, root).await.is_empty());
    // the grants above are the only rows
    assert_eq!(rows_before - rows, 2);
}

/// ace3's `test_author_only`, `test_delete_comment_wrong_user`, `test_comment_on_another_alert`,
/// `test_unknown_comment`, `test_unchanged_comment_is_not_a_change`,
/// `test_line_endings_alone_are_not_a_change` and `test_edit_is_stored_with_lf_line_breaks`.
#[tokio::test]
async fn only_its_author_edits_or_deletes_a_comment() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alice = writer(db, 0xA11CE).await;
    let bob = writer(db, 0xB0B).await;
    let admin = admin(db).await;
    let root = an_alert(db).await;
    let other = an_alert(db).await;
    let id = service(db)
        .add_alert_comment(&alice, &[root], "first line\r\nsecond line")
        .await
        .expect("comments")
        .added[0]
        .1;
    let rows = audit_rows(db).await.len();
    for not_hers in [&bob, &admin] {
        assert!(matches!(
            service(db)
                .edit_alert_comment(not_hers, root, id, "mine now")
                .await,
            Err(ServiceError::Forbidden(_))
        ));
        assert!(matches!(
            service(db).delete_alert_comment(not_hers, root, id).await,
            Err(ServiceError::Forbidden(_))
        ));
    }
    // on another alert, and no such comment
    assert!(matches!(
        service(db)
            .edit_alert_comment(&alice, other, id, "edited")
            .await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service(db).delete_alert_comment(&alice, other, id).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service(db)
            .edit_alert_comment(&alice, root, 999_999, "edited")
            .await,
        Err(ServiceError::NotFound(_))
    ));
    // an edit that differs only by its line breaks and ends isn't one
    for sent in ["first line\r\nsecond line", " first line\nsecond line\r\n"] {
        let same = service(db)
            .edit_alert_comment(&alice, root, id, sent)
            .await
            .expect("changes nothing");
        assert_eq!(same.edited_at, None, "{sent:?}");
    }
    assert!(matches!(
        service(db)
            .edit_alert_comment(&alice, root, id, " \n")
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    let comments = comments_on(db, root).await;
    assert_eq!(comments[0].comment, "first line\nsecond line");
    assert_eq!(comments[0].edited_at, None);
    assert!(comments_on(db, other).await.is_empty());
    // its author edits it with LF line breaks, and deletes it
    let edited = service(db)
        .edit_alert_comment(&alice, root, id, "first\r\nsecond")
        .await
        .expect("edits");
    assert_eq!(edited.comment, "first\nsecond");
    service(db)
        .delete_alert_comment(&alice, root, id)
        .await
        .expect("deletes");
    assert!(matches!(
        service(db).delete_alert_comment(&alice, root, id).await,
        Err(ServiceError::NotFound(_))
    ));
}

/// ace3's `test_comments_oldest_first`: the list's rows, an alert's read and its tree carry its
/// comments oldest first, an alert without any an empty list, and a read gives the latest
/// `MAX_SHOWN_COMMENTS` of each. `alert_comments` reads those of several alerts, for an event's page.
#[tokio::test]
async fn an_alerts_reads_carry_its_comments_oldest_first() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let commented = an_alert(db).await;
    let quiet = an_alert(db).await;
    let service = service(db);
    for text in ["first", "second, with a comma"] {
        service
            .add_alert_comment(&actor, &[commented], text)
            .await
            .expect("comments");
    }
    let texts = |comments: &[AlertComment]| {
        comments
            .iter()
            .map(|c| c.comment.clone())
            .collect::<Vec<_>>()
    };
    let page = service
        .alerts(&actor, &AlertQuery::default(), None, None)
        .await
        .expect("lists");
    let of = |id: Uuid| {
        page.alerts
            .iter()
            .find(|alert| alert.id == id)
            .and_then(|alert| alert.comments.clone())
            .expect("read")
    };
    assert_eq!(texts(&of(commented)), ["first", "second, with a comma"]);
    assert!(of(quiet).is_empty());
    let tree = service.alert_tree(&actor, commented).await.expect("reads");
    assert_eq!(
        texts(tree.alert.summary.comments.as_deref().expect("read")),
        ["first", "second, with a comma"]
    );
    let both = service
        .alert_comments(&actor, &[commented, quiet])
        .await
        .expect("reads");
    assert_eq!(texts(&both[&commented]), ["first", "second, with a comma"]);
    assert!(!both.contains_key(&quiet));
    assert!(matches!(
        service
            .alert_comments(&actor, &vec![quiet; MAX_COMMENTED_ALERTS + 1])
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let reader = UserId(Uuid::from_u128(0xC1));
    exists(db, &Holder::User(reader)).await;
    assert!(matches!(
        service.alert_comments(&user(reader), &[commented]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));

    // past the bound, the latest, oldest first
    let shown = usize::try_from(MAX_SHOWN_COMMENTS).expect("small");
    for n in 0..shown {
        service
            .add_alert_comment(&actor, &[quiet], &format!("note {n}"))
            .await
            .expect("comments");
    }
    let comments = comments_on(db, quiet).await;
    assert_eq!(comments.len(), shown);
    assert_eq!(comments[0].comment, "note 0");
    service
        .add_alert_comment(&actor, &[quiet], "the newest")
        .await
        .expect("comments");
    let comments = comments_on(db, quiet).await;
    assert_eq!(comments.len(), shown);
    assert_eq!(comments[0].comment, "note 1");
    assert_eq!(comments[shown - 1].comment, "the newest");
}

/// ace3's `test_alert_comments_are_not_exported`: the AI API's process reads as a role that can't read
/// comments (migration 0064), so a service with the AI surface gives its alerts none.
#[tokio::test]
async fn the_ai_apis_reads_carry_no_comments() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let root = an_alert(db).await;
    service(db)
        .add_alert_comment(&actor, &[root], "an analyst's note")
        .await
        .expect("comments");
    let ai = service(db).with_ai(ace_service::ai::AiSurface::new(Arc::new(
        ace_service::ai::PgLimiter::new(db.clone()),
    )));
    assert_eq!(
        ai.alert(&actor, root)
            .await
            .expect("reads")
            .summary
            .comments,
        None
    );
    let preview = ai.alert_preview(&actor, root).await.expect("preview");
    assert_eq!(preview.latest_comment, None);
    assert!(preview.work.is_none());
    assert_eq!(preview.remediation, None);
    let page = ai
        .alerts(&actor, &AlertQuery::default(), None, None)
        .await
        .expect("lists");
    assert!(page.alerts.iter().all(|alert| alert.comments.is_none()));
    // the role can't read the table at all
    let granted: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('ace_rs_ai', 'analysis.alert_comments', 'SELECT')",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert!(!granted);
}

/// ace3's `test_set_dispositions_normalizes_comment`, `test_set_disposition_empty_comment_stripped` and
/// `test_set_disposition_special_characters_in_comment`: an analyst's disposition with a comment adds
/// it to the alert, normalized, in the disposition's transaction and named in its row; a blank one is
/// none; one from an actor that isn't a person, or with a disposition that's refused, leaves nothing.
#[tokio::test]
async fn a_disposition_with_a_comment_adds_it_to_the_alert() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let alice = writer(db, 0xA11CE).await;
    let root = an_alert(db).await;
    let service = service(db);
    service
        .disposition(
            &alice,
            root,
            "FALSE_POSITIVE",
            None,
            Some("  it's <the> vendor's & \"mailer\"\r\n"),
        )
        .await
        .expect("dispositions");
    let comments = comments_on(db, root).await;
    assert_eq!(
        comments
            .iter()
            .map(|c| c.comment.as_str())
            .collect::<Vec<_>>(),
        ["it's <the> vendor's & \"mailer\""]
    );
    assert!(comments[0].is_by(&alice));
    let audit = last_audit(db).await;
    assert_eq!(audit.action, "disposition");
    assert_eq!(audit.details["comment"], "it's <the> vendor's & \"mailer\"");

    // a blank comment is none
    service
        .disposition(&alice, root, "WEAPONIZATION", None, Some(" \r\n "))
        .await
        .expect("dispositions");
    assert_eq!(comments_on(db, root).await.len(), 1);
    assert!(last_audit(db).await.details.get("comment").is_none());

    // one that's too long, from a key nobody owns, and with a disposition that's refused
    let rows = audit_rows(db).await.len();
    let long = "x".repeat(ace_service::MAX_COMMENT_CHARS + 1);
    assert!(matches!(
        service
            .disposition(&alice, root, "DELIVERY", None, Some(&long))
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    let key_id = ApiKeyId(Uuid::from_u128(0x4E3));
    exists(db, &Holder::ApiKey(key_id)).await;
    grant(db, &Holder::ApiKey(key_id), "alert", "write", Effect::Allow).await;
    let rows = rows + 1;
    assert!(matches!(
        service
            .disposition(&key(key_id, None), root, "DELIVERY", None, Some("x"))
            .await,
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        service
            .disposition(&alice, root, "NOT_ONE", None, Some("x"))
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert_eq!(
        row(db, root).await.disposition.as_deref(),
        Some("WEAPONIZATION")
    );
    assert_eq!(comments_on(db, root).await.len(), 1);
    assert_eq!(audit_rows(db).await.len(), rows);
}

/// What ace3's version rotation and index task are for: a change to a comment reaches what reads the
/// alert. Each add, edit and delete asks for its search documents again.
#[tokio::test]
async fn a_comment_change_asks_for_its_alerts_search_documents_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let root = an_alert(db).await;
    let not_alert = alert(db).await;
    let due = || async {
        sqlx::query_scalar::<_, i64>("SELECT version FROM search.due WHERE root_id = $1")
            .bind(root)
            .fetch_optional(db.pool())
            .await
            .expect("reads")
    };
    sqlx::query("DELETE FROM search.due")
        .execute(db.pool())
        .await
        .expect("empties");
    let id = service(db)
        .add_alert_comment(&actor, &[root, not_alert], "first")
        .await
        .expect("comments")
        .added[0]
        .1;
    assert_eq!(due().await, Some(1));
    service(db)
        .edit_alert_comment(&actor, root, id, "first")
        .await
        .expect("changes nothing");
    assert_eq!(due().await, Some(1), "no edit, no request");
    service(db)
        .edit_alert_comment(&actor, root, id, "second")
        .await
        .expect("edits");
    assert_eq!(due().await, Some(2));
    service(db)
        .delete_alert_comment(&actor, root, id)
        .await
        .expect("deletes");
    assert_eq!(due().await, Some(3));
    let others: i64 = sqlx::query_scalar("SELECT count(*) FROM search.due WHERE root_id <> $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(others, 0, "a root that isn't an alert isn't indexed");
}
