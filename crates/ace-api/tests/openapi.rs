use crate::ai::ai_router;
use crate::alerts::{
    add_observables, commonalities, detection_points, directives, dispositions, downloads, lists,
    looks_up, owners, reads_graph, reads_observables, reads_one, submits, verdicts,
};
use crate::archives_and_qa::{crashes, email_archive, email_archive_copies, yara_qa};
use crate::common::*;
use crate::data_health::data_health;
use crate::filters_and_events::{commands, events, filters_and_exports, saved_filters};
use crate::hunts_and_remediations::{hunts_router, remediation_routers};
use crate::lists_and_ops::{cache, detection_router, lists_router, monitoring};
use crate::signature_tuning::signature_tuning;
use crate::svs_review_and_search::{search_router, svs_association, svs_review};
use crate::svs_runs::{svs_coverage, svs_run_reads, svs_runs};
use crate::svs_samples::{svs_catalog, svs_samples, svs_validations};
use crate::users_and_auth::{alert_comments, comments, manages_users, preferences, serves_me};

/// The ping answers with no credential, with one that isn't valid and with a valid one, and with the
/// database gone, so it checks nothing but that the API answers. It closes the stack's pool, so it
/// goes last.
pub(crate) async fn pings(client: &mut Client<'_>, token: &str) {
    let pong = json!({"result": "pong"});
    let wrong = "ace-rs-k_00000000-0000-0000-0000-000000000000_x";
    for credential in [None, Some(wrong), Some(token)] {
        let body = client
            .json(
                Method::GET,
                PING,
                PING,
                credential,
                Send::Nothing,
                StatusCode::OK,
            )
            .await;
        assert_eq!(body, pong, "with {credential:?}");
    }
    let pool = client.stack.test_db.db().pool();
    pool.close().await;
    assert!(pool.is_closed());
    let body = client
        .json(Method::GET, PING, PING, None, Send::Nothing, StatusCode::OK)
        .await;
    assert_eq!(body, pong, "with the database closed");
}

/// ace3's `observable_types` router: every type the binary has, in name order, with what the registry
/// says of each. This process installs no list, so it's `BUILTIN`; `ace-site-example`'s test sees a
/// site's own type through its binary.
pub(crate) async fn lists_types(client: &mut Client<'_>, token: &str) {
    let body = client
        .json(
            Method::GET,
            TYPES,
            TYPES,
            Some(token),
            Send::Nothing,
            StatusCode::OK,
        )
        .await;
    let types = body["types"].as_array().expect("types");
    let names: Vec<&str> = types.iter().filter_map(|t| t["name"].as_str()).collect();
    let builtin: Vec<&str> = ObservableKind::BUILTIN.iter().map(|k| k.as_str()).collect();
    assert_eq!(names, builtin, "every built-in type, in name order");
    let named = |name: &str| {
        types
            .iter()
            .find(|t| t["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name} is listed"))
    };
    assert_eq!(
        named("email_cc"),
        json!({
            "name": "email_cc",
            "parent": "email_address",
            "deprecated": false,
            "default_display_type": "Mail CC",
            "description": ObservableKind::EmailCc.description(),
        })
    );
    assert_eq!(
        named("cidr")["deprecated"],
        true,
        "deprecated types are listed"
    );
    assert_eq!(named("fqdn")["parent"], Value::Null);
}

/// The Done check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_documented_status_is_tested() {
    let stack = stack().await;
    let mut client = Client::new(&stack);
    let token = key(
        &stack,
        &[
            "alert:read",
            "alert:write",
            "alert:create",
            "observable:read",
            "crash:read",
            "email:read",
            "signature:read",
            "signature:download",
            "signature:qa_purge",
        ],
    )
    .await;
    let bytes = b"PK\x03\x04 not really a zip, but a file".to_vec();
    let (id, file) = submitted_file(&mut client, &token, &bytes).await;

    refuses_without_a_credential_or_a_permission(&mut client, id, file).await;
    submits(&mut client, &token).await;
    lists(&mut client, &token).await;
    reads_one(&mut client, &token, id).await;
    reads_observables(&mut client, &token, id, file).await;
    reads_graph(&mut client, &token).await;
    detection_points(&mut client, &token, id).await;
    verdicts(&mut client, &token).await;
    downloads(&mut client, &token, id, file, &bytes).await;
    dispositions(&mut client, &token).await;
    directives(&mut client, &token).await;
    add_observables(&mut client, &token).await;
    owners(&mut client).await;
    commonalities(&mut client, &token).await;
    looks_up(&mut client, &token, id, &bytes).await;
    lists_types(&mut client, &token).await;
    let admin = key(&stack, &["user:read", "user:write"]).await;
    manages_users(&mut client, &admin).await;
    serves_me(&mut client).await;
    crashes(&mut client, &token, id, file, &bytes).await;
    let keyless = stack_with(ace_core::email_archive::ArchiveConfig::default()).await;
    let seen = email_archive(&mut client, &keyless, &token).await;
    client.seen.extend(seen);
    email_archive_copies(&mut client, &token).await;
    commands(&mut client).await;
    yara_qa(&mut client, &token, id, file, &bytes).await;
    comments(&mut client, id, &bytes).await;
    alert_comments(&mut client).await;
    preferences(&mut client).await;
    filters_and_exports(&mut client, &token).await;
    saved_filters(&mut client).await;
    events(&mut client).await;
    lists_router(&mut client).await;
    detection_router(&mut client).await;
    monitoring(&mut client).await;
    cache(&mut client).await;
    search_router(&mut client).await;
    ai_router(&mut client).await;
    hunts_router(&mut client).await;
    remediation_routers(&mut client).await;
    svs_samples(&mut client, &token).await;
    svs_validations(&mut client, &token).await;
    svs_catalog(&mut client).await;
    svs_runs(&mut client).await;
    svs_run_reads(&mut client).await;
    svs_association(&mut client).await;
    svs_review(&mut client).await;
    svs_coverage(&mut client).await;
    signature_tuning(&mut client).await;
    data_health(&mut client).await;
    pings(&mut client, &token).await;

    assert_eq!(
        client.seen,
        documented(),
        "each status the document lists, and only those, was seen"
    );
}

/// `openapi.json` is what utoipa derives. `ACE_RS_WRITE_OPENAPI=1 cargo test -p ace-api` writes it.
#[tokio::test]
async fn the_committed_document_is_current() {
    let path = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    )
    .join("openapi.json");
    let derived = ace_api::openapi_json();
    if std::env::var_os("ACE_RS_WRITE_OPENAPI").is_some() {
        std::fs::write(&path, &derived).expect("writes the document");
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == derived,
        "{} isn't what the code derives: run `ACE_RS_WRITE_OPENAPI=1 cargo test -p ace-api` and commit it",
        path.display()
    );

    // the AI investigation API's listener has a document of its own (PLAN.md 7.15)
    let ai_path = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR"),
    )
    .join("openapi-ai.json");
    let ai_derived = ace_api::ai_openapi_json();
    if std::env::var_os("ACE_RS_WRITE_OPENAPI").is_some() {
        std::fs::write(&ai_path, &ai_derived).expect("writes the document");
    }
    let committed = std::fs::read_to_string(&ai_path).unwrap_or_default();
    assert!(
        committed == ai_derived,
        "{} isn't what the code derives: run `ACE_RS_WRITE_OPENAPI=1 cargo test -p ace-api` and commit it",
        ai_path.display()
    );

    // and each server serves its own, with no credential
    let stack = stack().await;
    for (base, document) in [(&stack.url, &derived), (&stack.ai_url, &ai_derived)] {
        let served = stack
            .http
            .get(format!("{base}/api/openapi.json"))
            .send()
            .await
            .expect("answered");
        assert_eq!(served.status(), 200);
        assert_eq!(&served.text().await.expect("a body"), document);
    }
}

/// The document's submission is the core's: the same fields, so a client the document guides sends
/// what the core reads.
#[test]
fn the_documented_submission_is_the_core_s() {
    let document: Value = serde_json::from_str(&ace_api::openapi_json()).expect("JSON");
    let schemas = &document["components"]["schemas"];
    let fields = |schema: &str| -> BTreeSet<String> {
        schemas[schema]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{schema} has properties"))
            .keys()
            .cloned()
            .collect()
    };
    let submission = Submission {
        description: "x".to_owned(),
        analysis_mode: Some("x".to_owned()),
        event_time: Some(chrono::Utc::now()),
        observables: vec![SubmittedObservable {
            kind: ObservableKind::Fqdn,
            value: "x".to_owned(),
            time: Some(chrono::Utc::now()),
            tags: vec![],
            directives: vec![],
            exclude_modules: vec![],
        }],
        file_yara_meta: Default::default(),
    };
    let core = serde_json::to_value(&submission).expect("JSON");
    let keys = |value: &Value| -> BTreeSet<String> {
        value
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(fields("SubmissionBody"), keys(&core));
    assert_eq!(
        fields("SubmittedObservableBody"),
        keys(&core["observables"][0])
    );
}

/// A page cursor is a place in a fixed order, so alerts that arrive while a client pages are on the
/// first page and never shift a later one, and nothing is seen twice or skipped.
#[tokio::test]
async fn paging_through_alerts_sees_each_once_while_more_arrive() {
    let stack = stack().await;
    let token = key(&stack, &["alert:read"]).await;
    let mut made = Vec::new();
    for n in 0..5 {
        made.push(alert(&stack, &format!("alert {n}"), &[]).await);
    }
    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let mut url = format!("{}{LIST}?limit=2", stack.url);
        if let Some(after) = &after {
            url.push_str(&format!("&after={after}"));
        }
        let page: Value = stack
            .http
            .get(url)
            .bearer_auth(&token)
            .send()
            .await
            .expect("answered")
            .json()
            .await
            .expect("a page");
        for alert in page["alerts"].as_array().expect("alerts") {
            seen.push(
                alert["id"]
                    .as_str()
                    .expect("an id")
                    .parse::<Uuid>()
                    .expect("a uuid"),
            );
        }
        // one arrives between pages
        alert(&stack, "late", &[]).await;
        match page["next"].as_str() {
            Some(next) => after = Some(next.to_owned()),
            None => break,
        }
    }
    made.reverse();
    assert_eq!(
        seen, made,
        "newest first, each once, and none that arrived meanwhile"
    );
}

/// A GUI session works as a key does, and the same-origin check refuses another site's write.
#[tokio::test]
async fn a_session_reads_and_another_site_can_t_write_with_it() {
    let stack = stack().await;
    let user = stack
        .service
        .create_user(
            &bootstrap(),
            &Username::new("analyst").expect("a name"),
            Password::new(PASSWORD),
            &Profile::default(),
        )
        .await
        .expect("makes a user");
    for grant in ["alert:read", "alert:write"] {
        let (major, minor) = grant.split_once(':').expect("a grant");
        stack
            .service
            .grant(
                &bootstrap(),
                &Holder::User(user),
                &PermissionPattern::new(major, minor).expect("a pattern"),
                Effect::Allow,
            )
            .await
            .expect("grants");
    }
    let session = stack
        .service
        .login("analyst", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let cookie = format!("ace_rs_session={}", session.token.expose());
    let id = alert(&stack, "an alert", &[]).await;

    let read = stack
        .http
        .get(format!("{}{}", stack.url, fill(ONE, id, 0)))
        .header("cookie", &cookie)
        .send()
        .await
        .expect("answered");
    assert_eq!(read.status(), 200);
    let disposition = |origin: &str| {
        stack
            .http
            .put(format!("{}{}", stack.url, fill(DISPOSITION, id, 0)))
            .header("cookie", &cookie)
            .header("origin", origin)
            .json(&json!({"disposition": "IGNORE"}))
            .send()
    };
    let refused = disposition("https://evil.example").await.expect("answered");
    assert_eq!(refused.status(), 403);
    let error: Value = refused.json().await.expect("a body");
    assert_eq!(error["error"], "this request came from another site");
    let host = stack.url.trim_start_matches("http://").to_owned();
    let allowed = disposition(&format!("http://{host}"))
        .await
        .expect("answered");
    assert_eq!(allowed.status(), 200, "{:?}", allowed.text().await);
    let by: Value =
        sqlx::query_scalar("SELECT dispositioned_by::jsonb FROM analysis.roots WHERE id = $1")
            .bind(id)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("the root");
    assert_eq!(by, json!({"kind": "user", "id": user.0, "name": "analyst"}));
}

/// PLAN.md 5.16: the Remediation filter in a link, as ace3's API takes it (its test_list.py's
/// `test_remediation`), refused to a caller who can't read remediations.
#[tokio::test]
async fn the_list_filters_by_remediation_state() {
    let stack = stack().await;
    let mut client = Client::new(&stack);
    let reader = key(&stack, &["alert:read", "remediation:read"]).await;
    let value = "<m@x>|alice@example.com";
    let failed = alert(&stack, "failed", &[(ObservableKind::EmailDelivery, value)]).await;
    let no_email = alert(&stack, "no email", &[]).await;
    sqlx::query(
        "INSERT INTO queue.actions (kind, handler, observable_type, observable_value, action, status, result)
         VALUES ('remediation', 'email_remediator', 'email_delivery', $1, 'remove', 'COMPLETED', 'FAILED')",
    )
    .bind(value)
    .execute(stack.test_db.db().pool())
    .await
    .expect("a remediation");
    let mut tx = stack.test_db.db().begin().await.expect("begins");
    ace_core::remediation_coverage::refresh_roots_in(&mut tx, &[failed])
        .await
        .expect("refreshes coverage");
    tx.commit().await.expect("commits");
    let mut list = async |filter: &str, status: StatusCode| {
        client
            .json(
                Method::GET,
                LIST,
                &format!("{LIST}?f={filter}&sort=description&dir=asc"),
                Some(&reader),
                Send::Nothing,
                status,
            )
            .await
    };
    let ids = |page: &Value| -> Vec<String> {
        page["alerts"]
            .as_array()
            .expect("alerts")
            .iter()
            .map(|a| a["id"].as_str().expect("an id").to_owned())
            .collect()
    };
    let (failed, no_email) = (failed.to_string(), no_email.to_string());
    let page = list("remediation:any:Failed", StatusCode::OK).await;
    assert_eq!(ids(&page), std::slice::from_ref(&failed));
    let page = list("!remediation:Any:failed", StatusCode::OK).await;
    assert_eq!(ids(&page), std::slice::from_ref(&no_email));
    let page = list("remediation:email_remediator:failed", StatusCode::OK).await;
    assert_eq!(ids(&page), std::slice::from_ref(&failed));
    // a source with no rows sees no remediation of either
    let page = list("remediation:some_probe:none", StatusCode::OK).await;
    assert_eq!(ids(&page), [failed.clone(), no_email.clone()]);
    let page = list("remediation:Any:failed,Any:none", StatusCode::OK).await;
    assert_eq!(page["total"], 2);
    for bad in ["remediation:Any:gone", "remediation:failed"] {
        list(bad, StatusCode::BAD_REQUEST).await;
    }

    let alerts_only = key(&stack, &["alert:read"]).await;
    let refused = client
        .json(
            Method::GET,
            LIST,
            &format!("{LIST}?f=!remediation:Any:failed"),
            Some(&alerts_only),
            Send::Nothing,
            StatusCode::FORBIDDEN,
        )
        .await;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("remediation:read")),
        "{refused}"
    );
}
