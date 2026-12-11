use super::common::*;

#[test]
fn each_rule() {
    const FILE: ObservableKind = ObservableKind::File;
    const FQDN: ObservableKind = ObservableKind::Fqdn;
    const DKIM_DOMAIN: ObservableKind = ObservableKind::EmailDkimSigningDomain;
    struct Case {
        what: &'static str,
        module: &'static str,
        kind: ObservableKind,
        directives: &'static [&'static str],
        exclude: &'static [&'static str],
        mode: &'static str,
        results: &'static [&'static str],
        expected: Result<(), Ineligible>,
    }
    let case = |what, module, kind, mode, expected| Case {
        what,
        module,
        kind,
        directives: &[],
        exclude: &[],
        mode,
        results: &[],
        expected,
    };
    let cases = [
        case(
            "takes its input type",
            "email_analyzer",
            FILE,
            "email",
            Ok(()),
        ),
        case(
            "takes a type that extends its input",
            "rdap_analyzer",
            DKIM_DOMAIN,
            "correlation",
            Ok(()),
        ),
        case(
            "doesn't take the type",
            "email_analyzer",
            FQDN,
            "email",
            Err(Ineligible::NotAnInput),
        ),
        case(
            "the mode doesn't run its group",
            "rdap_analyzer",
            FQDN,
            "email",
            Err(Ineligible::NotInMode),
        ),
        case(
            "no group names it",
            "splunk_api",
            FQDN,
            "analysis",
            Err(Ineligible::NotInMode),
        ),
        case(
            "the mode enables it by name",
            "alert_added_to_event",
            FQDN,
            "dispositioned",
            Ok(()),
        ),
        case(
            "the mode disables it",
            "yara_scanner_v3_4",
            FILE,
            "test",
            Err(Ineligible::NotInMode),
        ),
        case(
            "an unknown mode runs nothing",
            "email_analyzer",
            FILE,
            "no_such_mode",
            Err(Ineligible::NotInMode),
        ),
        Case {
            directives: &["no_scan"],
            ..case(
                "no_scan keeps the YARA module off",
                "yara_scanner_v3_4",
                FILE,
                "email",
                Err(Ineligible::Directive("no_scan".to_owned())),
            )
        },
        Case {
            directives: &["no_scan"],
            ..case(
                "no_scan leaves other modules alone",
                "archive",
                FILE,
                "email",
                Ok(()),
            )
        },
        Case {
            directives: &["whitelisted"],
            ..case(
                "a whitelisted directive keeps nothing off, since ace3 removed whitelisting (8617ba8e)",
                "archive",
                FILE,
                "email",
                Ok(()),
            )
        },
        Case {
            directives: &["original_email", "exclude_all"],
            ..case(
                "exclude_all keeps every module off",
                "archive",
                FILE,
                "email",
                Err(Ineligible::Directive("exclude_all".to_owned())),
            )
        },
        Case {
            exclude: &["archive"],
            ..case(
                "the observable excludes it",
                "archive",
                FILE,
                "email",
                Err(Ineligible::Excluded),
            )
        },
        case(
            "a dependency has no result yet",
            "test_depends_on_archive",
            FILE,
            "test",
            Err(Ineligible::WaitingFor("archive".to_owned())),
        ),
        case(
            "a dependency the mode doesn't run doesn't hold it back",
            "test_depends_on_archive",
            FILE,
            "test_without_archive",
            Ok(()),
        ),
        Case {
            results: &["archive"],
            ..case(
                "a dependency has a result",
                "test_depends_on_archive",
                FILE,
                "test",
                Ok(()),
            )
        },
        Case {
            results: &["email_analyzer"],
            ..case(
                "a file without the directive the email logger requires",
                "email_logger",
                FILE,
                "email",
                Err(Ineligible::MissingDirective("original_email".to_owned())),
            )
        },
        Case {
            directives: &["original_email"],
            ..case(
                "the original email, before the email module's result",
                "email_logger",
                FILE,
                "email",
                Err(Ineligible::WaitingFor("email_analyzer".to_owned())),
            )
        },
        Case {
            directives: &["original_email"],
            results: &["email_analyzer"],
            ..case(
                "the original email, once the email module parsed it",
                "email_logger",
                FILE,
                "email",
                Ok(()),
            )
        },
        Case {
            directives: &["original_email", "exclude_all"],
            results: &["email_analyzer"],
            ..case(
                "a directive that keeps it off wins over one it requires",
                "email_logger",
                FILE,
                "email",
                Err(Ineligible::Directive("exclude_all".to_owned())),
            )
        },
    ];

    let catalog = Catalog::new(manifests());
    let modes = modes();
    for case in cases {
        let component = catalog.component(case.module).expect("a known module");
        let directives = strings(case.directives);
        let exclude = strings(case.exclude);
        let results: BTreeSet<&str> = case.results.iter().copied().collect();
        // as the orchestrator passes them: what the mode runs and the catalog has
        let mut mode_modules = modes.modules_in(case.mode);
        mode_modules.retain(|m| catalog.keys().contains(m));
        let got = check(
            component,
            Facts {
                kind: case.kind,
                directives: &directives,
                exclude_modules: &exclude,
                limit_modules: &[],
            },
            &mode_modules,
            &results,
        );
        assert_eq!(got, case.expected, "{}", case.what);
    }
}

/// PLAN.md decision 33: a module the overlay turns off (`enabled: false`) isn't in the catalog, so a
/// module that depends on it doesn't wait for it, as ace3's engine treats a dependency on a module it
/// didn't load, and decision 30 one the binary hasn't.
#[test]
fn a_dependency_turned_off_in_the_overlay_is_met() {
    let overlay =
        ace_sdk::Overlay::from_yaml("modules: {archive: {enabled: false}}").expect("parses");
    let catalog = Catalog::of(overlay.components(&manifests()).expect("components"));
    assert!(catalog.component("archive").is_none(), "no component of it");
    let component = catalog
        .component("test_depends_on_archive")
        .expect("the dependent");
    let modes = modes();
    let mut mode_modules = modes.modules_in("test");
    mode_modules.retain(|m| catalog.keys().contains(m));
    let got = check(
        component,
        Facts {
            kind: ObservableKind::File,
            directives: &[],
            exclude_modules: &[],
            limit_modules: &[],
        },
        &mode_modules,
        &BTreeSet::new(),
    );
    assert_eq!(got, Ok(()));
}

#[tokio::test]
async fn a_detection_mid_analysis_queues_the_correlation_group_for_the_tree() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, ids) = root_with(
        db,
        "email",
        &[
            (ObservableKind::File, EMAIL_SHA256),
            (ObservableKind::Fqdn, "evil.example.com"),
        ],
    )
    .await;
    file_type_says_email(db, root, ids[0]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .queue_eligible(&mut tx, root, Scope::All, false)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    // email mode runs the common, file and email groups: nothing for the fqdn yet
    let queued =
        |module: &str, value: &str| (module.to_owned(), value.to_owned(), "queued".to_owned());
    assert_eq!(
        tasks_of(db, root).await,
        [
            queued("archive", EMAIL_SHA256),
            queued("email_analyzer", EMAIL_SHA256),
            queued("yara_scanner_v3_4", EMAIL_SHA256),
        ]
    );

    // the YARA task lands a match, with a detection and a new fqdn, while the others wait
    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &scanner,
            &task,
            &result(json!({
                "analysis_type": "yara_scan_results",
                "schema_version": 1,
                "details": {"matches": ["evil_macro"]},
                "detections": [{"description": "matched rule evil_macro"}],
                "observables": [{"type": "fqdn", "value": "c2.example.com"}],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    assert_eq!(landed.mode_changed_to.as_deref(), Some("correlation"));

    let stored = tree::root(db.pool(), root)
        .await
        .expect("reads")
        .expect("exists");
    assert_eq!(stored.analysis_mode, "correlation");
    // RDAP for the fqdn that was already there and for the one the result added; the email
    // and archive tasks are still waiting
    let tasks = tasks_of(db, root).await;
    assert_eq!(
        tasks,
        [
            queued("archive", EMAIL_SHA256),
            queued("email_analyzer", EMAIL_SHA256),
            queued("rdap_analyzer", "c2.example.com"),
            queued("rdap_analyzer", "evil.example.com"),
            (
                "yara_scanner_v3_4".to_owned(),
                EMAIL_SHA256.to_owned(),
                "done".to_owned()
            ),
        ]
    );
    assert_eq!(landed.queued.len(), 2);
    let alerted: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT alerted_at FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert!(alerted.is_some());
    let detections: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.detections WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    assert_eq!(detections, 1);
}

/// ace3 removed whitelisting (8617ba8e): a `whitelisted` tag or directive is an ordinary one. A result
/// that adds them to the observable it analyzed stops nothing, and a detection in a root holding them
/// makes it an alert.
#[tokio::test]
async fn a_whitelisted_tag_stops_nothing_and_a_root_holding_one_alerts() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, ids) = root_with(db, "email", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    file_type_says_email(db, root, ids[0]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .queue_eligible(&mut tx, root, Scope::All, false)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");

    // a result tags the email whitelisted, as ace3's email module did for a whitelisted sender
    let parser = worker(
        &test_db,
        "parsers",
        &["email_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task = parser.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &parser,
            &task,
            &result(json!({
                "analysis_type": "email_analysis",
                "schema_version": 1,
                "details": {"parsing_error": null, "extraction_errors": [], "email": null},
                "analyzed": {"tags": ["whitelisted"], "directives": ["whitelisted"]},
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    assert_eq!(landed.mode_changed_to, None);
    let state =
        |module: &str, state: &str| (module.to_owned(), EMAIL_SHA256.to_owned(), state.to_owned());
    assert_eq!(
        tasks_of(db, root).await,
        [
            state("archive", "queued"),
            state("email_analyzer", "done"),
            state("yara_scanner_v3_4", "queued"),
        ],
        "the rest of the root's analysis goes on"
    );

    // a detection on the tagged file makes the root an alert
    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &scanner,
            &task,
            &result(json!({
                "analysis_type": "yara_scan_results",
                "schema_version": 1,
                "details": {"matches": ["evil"]},
                "detections": [{"description": "matched rule evil"}],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    assert_eq!(landed.mode_changed_to.as_deref(), Some("correlation"));
    let alerted: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT alerted_at FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert!(alerted.is_some(), "a root holding a whitelisted tag alerts");
}

#[tokio::test]
async fn a_result_makes_its_dependents_eligible_and_a_cancelled_dependency_fails_none() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, _) = root_with(db, "test", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .queue_eligible(&mut tx, root, Scope::All, false)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    let state_of = |tasks: &[(String, String, String)], module: &str| {
        tasks
            .iter()
            .find(|(m, _, _)| m == module)
            .map(|(_, _, state)| state.clone())
    };
    let tasks = tasks_of(db, root).await;
    assert_eq!(state_of(&tasks, "archive").as_deref(), Some("queued"));
    // the dependent waits for archive's result: no task, and nothing failed
    assert_eq!(state_of(&tasks, "test_depends_on_archive"), None);

    // the dependency is cancelled, as when its root's analysis is stopped
    sqlx::query(
        "UPDATE queue.tasks SET state = 'cancelled' WHERE root_id = $1 AND module = 'archive'",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("cancels");
    let mut tx = db.begin().await.expect("begins");
    assert!(
        orchestrator
            .queue_eligible(&mut tx, root, Scope::All, false)
            .await
            .expect("queues")
            .is_empty(),
        "another pass in the same mode leaves the cancelled task alone"
    );
    tx.commit().await.expect("commits");
    assert_eq!(
        state_of(&tasks_of(db, root).await, "test_depends_on_archive"),
        None
    );

    // a mode change runs the cancelled dependency again, and its result lets the dependent run
    let mut tx = db.begin().await.expect("begins");
    let requeued = orchestrator
        .set_mode(&mut tx, root, "test_again")
        .await
        .expect("changes the mode");
    tx.commit().await.expect("commits");
    assert_eq!(requeued.len(), 1);
    assert_eq!(
        state_of(&tasks_of(db, root).await, "archive").as_deref(),
        Some("queued")
    );
    let archiver = worker(&test_db, "archiver", &["archive"], Duration::from_secs(60)).await;
    let task = archiver.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &archiver,
            &task,
            &result(json!({
                "analysis_type": "archive_analysis",
                "schema_version": 1,
                "details": {"file_count": 0},
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    assert_eq!(landed.queued.len(), 1);
    let tasks = tasks_of(db, root).await;
    assert_eq!(state_of(&tasks, "archive").as_deref(), Some("done"));
    assert_eq!(
        state_of(&tasks, "test_depends_on_archive").as_deref(),
        Some("queued")
    );
}

/// A macro found in a document and in a part of it arrives with two redirections, and in either
/// order the tree keeps the same one.
#[tokio::test]
async fn an_observables_redirection_doesnt_depend_on_which_result_landed_first() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (low, high) = ("aa".repeat(32), "bb".repeat(32));
    for (first, second) in [(&low, &high), (&high, &low)] {
        let (root, _) = root_with(db, "test", &[(ObservableKind::Fqdn, "example.com")]).await;
        let mut tx = db.begin().await.expect("begins");
        for target in [first, second] {
            let mut macro_file =
                ace_results::NewObservable::new(ObservableKind::File, "cc".repeat(32));
            macro_file.redirection =
                Some(ObservableRef::new(ObservableKind::File, target.as_str()));
            tree::upsert_observable(&mut tx, root, &macro_file)
                .await
                .expect("upserts");
        }
        let mut plain = ace_results::NewObservable::new(ObservableKind::File, "cc".repeat(32));
        plain.redirection = None;
        tree::upsert_observable(&mut tx, root, &plain)
            .await
            .expect("upserts");
        tx.commit().await.expect("commits");
        let macro_ref = ObservableRef::new(ObservableKind::File, "cc".repeat(32));
        let id = tree::find_observable(db.pool(), root, &macro_ref)
            .await
            .expect("finds")
            .expect("is there");
        let target = tree::redirection(db.pool(), root, id).await.expect("reads");
        assert_eq!(
            target,
            Some(ObservableRef::new(ObservableKind::File, low.as_str()))
        );
    }
}

/// The walk ace3's `search_down` does: past an archive to the nearest email, by any route, to the
/// email's body parts. A cycle ends, an email with no body part is one, and nothing above a root is
/// none.
#[tokio::test]
async fn a_file_finds_the_body_of_the_email_that_carried_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (outer, nested, zip, doc, body, inner_body, outer_html) = (
        hash("a"),
        hash("b"),
        hash("c"),
        hash("d"),
        hash("e"),
        hash("f"),
        hash("0"),
    );
    let values = [&outer, &nested, &zip, &doc, &body, &inner_body, &outer_html];
    let files: Vec<(ObservableKind, &str)> = values
        .iter()
        .map(|value| (ObservableKind::File, value.as_str()))
        .collect();
    let (root, ids) = root_with(db, "test", &files).await;
    let (outer_id, nested_id, zip_id, doc_id, body_id, inner_id, html_id) =
        (ids[0], ids[1], ids[2], ids[3], ids[4], ids[5], ids[6]);
    let message = json!({"email": {}});

    // the outer email adds the nested one, its two body parts, and the nested one's zip, as ace3's
    // does; every part counts, in the order the email added them (ace3's `body_parts`)
    add_result(
        db,
        root,
        outer_id,
        "email_analysis",
        message.clone(),
        &[
            (body_id, Some("email.rfc822.unknown_text_plain_000.txt")),
            (nested_id, Some("email.rfc822.email_000.rfc822")),
            (html_id, Some("email.rfc822.unknown_text_html_001.html")),
            (zip_id, Some("a_000.zip")),
        ],
    )
    .await;
    let outer_body = vec![
        tree::EmailBodyFile {
            path: "email.rfc822.unknown_text_plain_000.txt".to_owned(),
            sha256: body.clone(),
            html: false,
        },
        tree::EmailBodyFile {
            path: "email.rfc822.unknown_text_html_001.html".to_owned(),
            sha256: outer_html.clone(),
            html: true,
        },
    ];
    assert_eq!(
        tree::carrying_email(db.pool(), root, zip_id)
            .await
            .expect("reads"),
        Some(outer_body)
    );

    // the nested email is nearer than the outer one, by the route through its own zip
    add_result(
        db,
        root,
        nested_id,
        "email_analysis",
        message.clone(),
        &[
            (inner_id, Some("x/email.rfc822.unknown_text_html_000.html")),
            (zip_id, Some("a.zip")),
        ],
    )
    .await;
    add_result(
        db,
        root,
        zip_id,
        "archive_analysis",
        json!({}),
        &[(doc_id, Some("a.zip.extracted/a.docx"))],
    )
    .await;
    let inner = vec![tree::EmailBodyFile {
        path: "x/email.rfc822.unknown_text_html_000.html".to_owned(),
        sha256: inner_body.clone(),
        html: true,
    }];
    assert_eq!(
        tree::carrying_email(db.pool(), root, doc_id)
            .await
            .expect("reads"),
        Some(inner.clone())
    );

    // a file that contains its own ancestor ends the walk
    add_result(
        db,
        root,
        doc_id,
        "archive_analysis",
        json!({}),
        &[(zip_id, Some("a.docx.extracted/a.zip"))],
    )
    .await;
    assert_eq!(
        tree::carrying_email(db.pool(), root, doc_id)
            .await
            .expect("reads"),
        Some(inner)
    );

    // no route to an email, and an email that couldn't be parsed isn't one
    assert_eq!(
        tree::carrying_email(db.pool(), root, outer_id)
            .await
            .expect("reads"),
        None
    );
    let (other_root, other) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, outer.as_str()),
            (ObservableKind::File, doc.as_str()),
        ],
    )
    .await;
    add_result(
        db,
        other_root,
        other[0],
        "email_analysis",
        json!({"email": null}),
        &[(other[1], Some("c.docx"))],
    )
    .await;
    assert_eq!(
        tree::carrying_email(db.pool(), other_root, other[1])
            .await
            .expect("reads"),
        None
    );

    // an email with no text part is still an email, with no body parts
    let (third_root, third) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, outer.as_str()),
            (ObservableKind::File, doc.as_str()),
        ],
    )
    .await;
    add_result(
        db,
        third_root,
        third[0],
        "email_analysis",
        message,
        &[(third[1], Some("c.docx"))],
    )
    .await;
    assert_eq!(
        tree::carrying_email(db.pool(), third_root, third[1])
            .await
            .expect("reads"),
        Some(Vec::new())
    );
}

/// An email still to be parsed holds back what reads its carrying email.
#[tokio::test]
async fn an_unfinished_email_is_pending_and_a_failed_one_isnt() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = "a".repeat(64);
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, hash.as_str())]).await;
    assert!(!tree::emails_pending(db.pool(), root).await.expect("reads"));
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(&mut tx, root, ids[0], "email_analyzer")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert!(tree::emails_pending(db.pool(), root).await.expect("reads"));
    let worker = worker(&test_db, "w", &["email_analyzer"], Duration::from_secs(30)).await;
    let task = worker.claim().await.expect("claims").expect("the task");
    assert!(tree::emails_pending(db.pool(), root).await.expect("reads"));
    worker.fail(task.id, "broke").await.expect("fails");
    assert!(!tree::emails_pending(db.pool(), root).await.expect("reads"));
}

/// What a module that runs last waits for: anything in the root but modules that run last.
#[tokio::test]
async fn a_module_that_runs_last_waits_for_every_other_module() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = "a".repeat(64);
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, hash.as_str())]).await;
    let last = ["xlmdeobfuscator".to_owned()];
    assert!(
        !tree::others_pending(db.pool(), root, &last)
            .await
            .expect("reads")
    );
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(&mut tx, root, ids[0], "xlmdeobfuscator")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert!(
        !tree::others_pending(db.pool(), root, &last)
            .await
            .expect("reads")
    );

    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(&mut tx, root, ids[0], "archive")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    assert!(
        tree::others_pending(db.pool(), root, &last)
            .await
            .expect("reads")
    );
    let worker = worker(&test_db, "w", &["archive"], Duration::from_secs(30)).await;
    let task = worker.claim().await.expect("claims").expect("the task");
    assert!(
        tree::others_pending(db.pool(), root, &last)
            .await
            .expect("reads")
    );
    worker.fail(task.id, "broke").await.expect("fails");
    assert!(
        !tree::others_pending(db.pool(), root, &last)
            .await
            .expect("reads")
    );
}

/// What a module that runs last waits for among those that run last: a task on a file below its
/// observable, as the email's lure_url_analyzer waits for xlmdeobfuscator on its attachment's decrypted
/// workbook, whose output has the URLs it reads. Not one on the same observable, above it, beside it, in
/// a cycle with it, or on another type, as email_thread_analyzer on the email's message_id, which waits
/// itself for the email logger on the email, so no two wait on each other.
#[tokio::test]
async fn a_module_that_runs_last_waits_for_one_below_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (email, xls, decrypted, sibling) = (hash("a"), hash("b"), hash("c"), hash("d"));
    let mut observables: Vec<(ObservableKind, &str)> = [&email, &xls, &decrypted, &sibling]
        .iter()
        .map(|value| (ObservableKind::File, value.as_str()))
        .collect();
    observables.push((ObservableKind::MessageId, "<a@example.com>"));
    let (root, ids) = root_with(db, "test", &observables).await;
    let (email_id, xls_id, decrypted_id, sibling_id, message_id) =
        (ids[0], ids[1], ids[2], ids[3], ids[4]);
    add_result(
        db,
        root,
        email_id,
        "email_analysis",
        json!({}),
        &[(xls_id, Some("invoice.xls")), (message_id, None)],
    )
    .await;
    add_result(
        db,
        root,
        xls_id,
        "msoffice_encryption_analysis",
        json!({}),
        &[(decrypted_id, Some("invoice.xls.decrypted"))],
    )
    .await;
    let last = [
        "lure_url_analyzer".to_owned(),
        "xlmdeobfuscator".to_owned(),
        "email_logger".to_owned(),
        "email_thread_analyzer".to_owned(),
    ];
    let pending = |id| {
        let last = &last;
        async move {
            tree::held_back(db.pool(), root, id, last)
                .await
                .expect("reads")
                .is_some()
        }
    };
    let queue = |id, module: &'static str| async move {
        let mut tx = db.begin().await.expect("begins");
        ace_core::queue::enqueue(&mut tx, root, id, module)
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    };
    queue(email_id, "lure_url_analyzer").await;
    queue(email_id, "email_logger").await;
    queue(sibling_id, "xlmdeobfuscator").await;
    queue(message_id, "email_thread_analyzer").await;
    // the same observable's, one beside it and one below that isn't on a file don't hold it back
    assert!(!pending(email_id).await);
    assert!(!pending(message_id).await, "nor does one above");
    queue(decrypted_id, "xlmdeobfuscator").await;
    assert!(pending(email_id).await, "one below holds it back");
    let held = |id| {
        let last = &last;
        async move {
            tree::held_back(db.pool(), root, id, last)
                .await
                .expect("reads")
        }
    };
    assert_eq!(held(email_id).await, Some(tree::HeldBack::ByLastBelow));
    // anything that doesn't run last holds back every one, which is read first
    queue(sibling_id, "archive").await;
    assert_eq!(held(email_id).await, Some(tree::HeldBack::ByOthers));
    assert_eq!(held(decrypted_id).await, Some(tree::HeldBack::ByOthers));
    let archive = worker(&test_db, "a", &["archive"], Duration::from_secs(30)).await;
    let task = archive.claim().await.expect("claims").expect("the task");
    archive.fail(task.id, "broke").await.expect("fails");
    assert!(pending(xls_id).await, "however far below");
    assert!(!pending(decrypted_id).await, "one above doesn't");
    // until it's finished
    let worker = worker(&test_db, "w", &["xlmdeobfuscator"], Duration::from_secs(30)).await;
    while let Some(task) = worker.claim().await.expect("claims") {
        assert!(pending(email_id).await, "running, it still holds it back");
        worker.fail(task.id, "broke").await.expect("fails");
    }
    assert!(!pending(email_id).await);
    // in a cycle, each is above the other, so neither waits
    add_result(
        db,
        root,
        decrypted_id,
        "archive_analysis",
        json!({}),
        &[(email_id, Some("again.eml"))],
    )
    .await;
    queue(xls_id, "xlmdeobfuscator").await;
    assert!(!pending(email_id).await && !pending(xls_id).await);
}

/// A task that runs last and waits for every other module is due as soon as the last of them ends,
/// however long its wait had grown, with its wait's record as it was, the step its next wait doubles
/// from, and no delay of its module's. Nothing else moves: not while another module's task is left, a module's own delay
/// among them, which keeps its time, and not a task that waits for one below it.
#[tokio::test]
async fn a_task_held_back_for_the_others_is_due_when_the_last_of_them_ends() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (file, below) = (hash("a"), hash("b"));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, file.as_str()),
            (ObservableKind::File, below.as_str()),
            (ObservableKind::Fqdn, "example.com"),
        ],
    )
    .await;
    let queue = |id, module: &'static str| async move {
        let mut tx = db.begin().await.expect("begins");
        ace_core::queue::enqueue(&mut tx, root, id, module)
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    };
    for (id, module) in [
        (ids[0], "xlmdeobfuscator"),
        (ids[1], "xlmdeobfuscator"),
        (ids[0], "lure_url_analyzer"),
        (ids[0], "archive"),
        (ids[1], "archive"),
        (ids[2], "proxy_domain_splunk"),
    ] {
        queue(id, module).await;
    }
    let lease = Duration::from_secs(30);
    let minute = Duration::from_secs(60);
    // as the lease holds them back: two for the others, for a minute, as after many asks, and one
    // for a task below it
    let last = worker(
        &test_db,
        "last",
        &["xlmdeobfuscator", "lure_url_analyzer"],
        lease,
    )
    .await;
    let mut held = Vec::new();
    while let Some(task) = last.claim().await.expect("claims") {
        let by = if task.module == "lure_url_analyzer" {
            tree::HeldBack::ByLastBelow
        } else {
            tree::HeldBack::ByOthers
        };
        let wait = ace_core::queue::HeldBackWait { by, step: 6 };
        last.hold(task.id, minute, Some(wait)).await.expect("holds");
        held.push(task.id);
    }
    assert_eq!(held.len(), 3);
    let record = || async {
        sqlx::query_as::<_, (i64, Option<String>, Option<i32>, i32, bool)>(
            "SELECT id, held_back_by, held_back_step, delays, first_delayed_at IS NULL
             FROM queue.tasks
             WHERE root_id = $1 AND module = 'xlmdeobfuscator' ORDER BY id",
        )
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("reads")
    };
    let before = record().await;
    // a module's own delay, which is another module's task still to run
    let splunk = worker(&test_db, "splunk", &["proxy_domain_splunk"], lease).await;
    let delayed = splunk.claim().await.expect("claims").expect("the task");
    // a minute, far past what the steps below take however slowly the database answers, so the
    // task is still delayed at the end of them; its delay is then ended by moving its time back
    // (issue #43)
    let due = splunk
        .delay(delayed.id, minute, &json!({"sid": "1"}))
        .await
        .expect("delays");

    let archive = worker(&test_db, "archive", &["archive"], lease).await;
    let task = archive.claim().await.expect("claims").expect("the task");
    archive.complete(task.id).await.expect("completes");
    assert!(
        last.claim().await.expect("claims").is_none(),
        "an archive task is left"
    );
    let task = archive.claim().await.expect("claims").expect("the task");
    archive.fail(task.id, "broke").await.expect("fails");
    assert!(
        last.claim().await.expect("claims").is_none(),
        "the Splunk task is left, delayed"
    );
    assert!(
        splunk.claim().await.expect("claims").is_none(),
        "and its own delay is as long as it was"
    );
    assert_eq!(splunk.next_due().await.expect("reads"), Some(due));

    sqlx::query("UPDATE queue.tasks SET run_after = now() WHERE id = $1")
        .bind(delayed.id.0)
        .execute(db.pool())
        .await
        .expect("ends the delay");
    let task = splunk.claim().await.expect("claims").expect("the task");
    assert_eq!(task.id, delayed.id);
    splunk.complete(task.id).await.expect("completes");
    // the last of the others ended: both are due, 58 seconds early
    let mut woken = Vec::new();
    while let Some(task) = last.claim().await.expect("claims") {
        assert_eq!(task.module, "xlmdeobfuscator");
        assert_eq!(
            task.held_back,
            Some(ace_core::queue::HeldBackWait {
                by: tree::HeldBack::ByOthers,
                step: 6
            }),
            "the wait the lease doubles its next from"
        );
        assert!(task.delayed.is_none(), "its module never delayed it");
        woken.push(task.id);
    }
    assert_eq!(
        woken.len(),
        2,
        "the one waiting for a task below keeps its wait"
    );
    assert_eq!(record().await, before, "nothing of the waits' record moved");
    let lure: String = sqlx::query_scalar(
        "SELECT state::text FROM queue.tasks WHERE root_id = $1 AND module = 'lure_url_analyzer'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(lure, "delayed");
}

/// A task of a module that runs last that hasn't asked yet isn't marked as held back, so it counts as
/// another module's and the others' wait stands; a task's end, or its hold when the lease holds that
/// one back for a task below it (`Worker::hold`), wakes them then. A cancelled root's tasks
/// stay cancelled.
#[tokio::test]
async fn a_task_that_has_not_asked_yet_puts_the_wake_off_until_it_has() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (file, below) = (hash("a"), hash("b"));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, file.as_str()),
            (ObservableKind::File, below.as_str()),
        ],
    )
    .await;
    let queue = |id, module: &'static str| async move {
        let mut tx = db.begin().await.expect("begins");
        ace_core::queue::enqueue(&mut tx, root, id, module)
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    };
    let lease = Duration::from_secs(30);
    let minute = Duration::from_secs(60);
    let held_back = |by| Some(ace_core::queue::HeldBackWait { by, step: 0 });
    let last = worker(&test_db, "last", &["xlmdeobfuscator"], lease).await;
    // held back for the last other task
    queue(ids[1], "xlmdeobfuscator").await;
    queue(ids[0], "archive").await;
    let first = last.claim().await.expect("claims").expect("the task");
    last.hold(first.id, minute, held_back(tree::HeldBack::ByOthers))
        .await
        .expect("holds");
    // and one that hasn't asked
    queue(ids[0], "xlmdeobfuscator").await;
    let archive = worker(&test_db, "archive", &["archive"], lease).await;
    let task = archive.claim().await.expect("claims").expect("the task");
    archive.complete(task.id).await.expect("completes");
    let fresh = last
        .claim()
        .await
        .expect("claims")
        .expect("the one not asked");
    assert_eq!(fresh.observable.id, ids[0]);
    assert!(
        last.claim().await.expect("claims").is_none(),
        "the first one's wait stands"
    );
    // the lease holds the fresh one back for the one below it, and says so
    last.hold(fresh.id, minute, held_back(tree::HeldBack::ByLastBelow))
        .await
        .expect("holds");
    let woken = last.claim().await.expect("claims").expect("the first");
    assert_eq!(woken.id, first.id);
    assert!(
        last.claim().await.expect("claims").is_none(),
        "the one held back for a task below keeps its wait"
    );

    // a cancelled root: its held tasks are cancelled, and an end wakes none of them
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, file.as_str())]).await;
    for module in ["xlmdeobfuscator", "archive"] {
        let mut tx = db.begin().await.expect("begins");
        ace_core::queue::enqueue(&mut tx, root, ids[0], module)
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    }
    let task = last.claim().await.expect("claims").expect("the task");
    last.hold(task.id, minute, held_back(tree::HeldBack::ByOthers))
        .await
        .expect("holds");
    let running = archive.claim().await.expect("claims").expect("the task");
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::cancel_root(&mut tx, root)
        .await
        .expect("cancels");
    tx.commit().await.expect("commits");
    archive.cancelled(running.id).await.expect("ends");
    assert!(last.claim().await.expect("claims").is_none());
    assert_eq!(
        tasks_of(db, root).await,
        [
            ("archive".to_owned(), file.clone(), "cancelled".to_owned()),
            ("xlmdeobfuscator".to_owned(), file, "cancelled".to_owned()),
        ]
    );
}

/// The core's wait for a task that runs last. One held back by the others waits the whole 32 s at
/// once, since their last end wakes it (`queue::check_completion`); asking again sooner only asks
/// what the wake answers. One held back by a task below it, which nothing wakes, starts at 250 ms
/// and doubles to 32 s while that holds it back, and starts low again when the reason changes.
#[test]
fn a_task_held_back_by_the_others_waits_for_their_wake() {
    use ace_core::queue::HeldBackWait;
    use tree::HeldBack::{ByLastBelow, ByOthers};
    let ms = Duration::from_millis;
    let mut before = None;
    for _ in 0..3 {
        let (wait, after) = HeldBackWait::next(before, ByOthers);
        assert_eq!(
            after,
            ms(32_000),
            "held back by the others, {before:?} before"
        );
        before = Some(wait);
    }
    let mut waits = Vec::new();
    for _ in 0..9 {
        let (wait, after) = HeldBackWait::next(before, ByLastBelow);
        waits.push(after);
        before = Some(wait);
    }
    assert_eq!(
        waits,
        [250, 500, 1000, 2000, 4000, 8000, 16_000, 32_000, 32_000].map(ms),
        "below it: from 250 ms, as the others' wait ended"
    );
    assert_eq!(
        HeldBackWait::next(before, ByOthers).1,
        ms(32_000),
        "the others again, after a long wait below"
    );
}

/// The others' last task can end between the lease's read that they're pending and its hold, while
/// the task held back is still running and unmarked, so that end wakes nothing. The hold then wakes
/// it itself, under the root's lock both take, so it doesn't sit out its 32 s.
#[tokio::test]
async fn a_hold_after_the_others_last_end_is_due_at_once() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let file = "a".repeat(64);
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, file.as_str())]).await;
    for module in ["xlmdeobfuscator", "archive"] {
        let mut tx = db.begin().await.expect("begins");
        ace_core::queue::enqueue(&mut tx, root, ids[0], module)
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    }
    let lease = Duration::from_secs(30);
    let last = worker(&test_db, "last", &["xlmdeobfuscator"], lease).await;
    let archive = worker(&test_db, "archive", &["archive"], lease).await;
    let task = last.claim().await.expect("claims").expect("the task");
    // the lease read the archive task as pending; it ends before the hold
    let other = archive.claim().await.expect("claims").expect("the task");
    archive.complete(other.id).await.expect("completes");
    let (wait, after) = ace_core::queue::HeldBackWait::next(None, tree::HeldBack::ByOthers);
    last.hold(task.id, after, Some(wait)).await.expect("holds");
    let again = last.claim().await.expect("claims");
    assert_eq!(again.map(|t| t.id), Some(task.id), "due at once");
}

/// A task that runs last whose module delays it after the core held it back waits for its module's
/// delay, not the core's: the end of the last other task doesn't wake it, and it no longer counts as
/// held back, so it puts off the wake of those that are until it ends.
#[tokio::test]
async fn a_module_delay_after_a_hold_is_not_woken_as_held_back() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (one, two) = (hash("a"), hash("b"));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, one.as_str()),
            (ObservableKind::File, two.as_str()),
        ],
    )
    .await;
    for (id, module) in [
        (ids[0], "xlmdeobfuscator"),
        (ids[1], "xlmdeobfuscator"),
        (ids[0], "archive"),
    ] {
        let mut tx = db.begin().await.expect("begins");
        ace_core::queue::enqueue(&mut tx, root, id, module)
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    }
    let lease = Duration::from_secs(30);
    let minute = Duration::from_secs(60);
    let others = Some(ace_core::queue::HeldBackWait {
        by: tree::HeldBack::ByOthers,
        step: 0,
    });
    let last = worker(&test_db, "last", &["xlmdeobfuscator"], lease).await;
    // one held back and then run, which delays itself; the other held back
    let own = last.claim().await.expect("claims").expect("a task");
    last.hold(own.id, Duration::ZERO, others)
        .await
        .expect("holds");
    let held = last.claim().await.expect("claims").expect("the other");
    last.hold(held.id, minute, others).await.expect("holds");
    let own = last
        .claim()
        .await
        .expect("claims")
        .expect("the first again");
    assert_eq!(own.held_back, others);
    let due = last
        .delay(own.id, minute, &json!({"asked": 1}))
        .await
        .expect("delays");
    let archive = worker(&test_db, "archive", &["archive"], lease).await;
    let task = archive.claim().await.expect("claims").expect("the task");
    archive.complete(task.id).await.expect("completes");
    assert!(
        last.claim().await.expect("claims").is_none(),
        "the module's delay stands, and puts the held one's wake off"
    );
    let run_after: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT run_after FROM queue.tasks WHERE id = $1")
            .bind(own.id.0)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    assert_eq!(run_after, due, "its own delay's time");
}

/// Migration 0089 moves a hold the lease wrote as a delay before it to the hold's own columns, and
/// takes the delay record that was the hold's off the task. Its UPDATE runs here on rows as they were
/// before it: a held task, a module's own delay, and a task that ended after a hold, which it leaves.
#[tokio::test]
async fn migration_0089_moves_a_hold_written_as_a_delay() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let migration = include_str!("../../migrations/0089_held_back.sql");
    let start = migration
        .find("UPDATE queue.tasks")
        .expect("the migration's move");
    let hash = |c: &str| c.repeat(64);
    let (one, two, three) = (hash("a"), hash("b"), hash("c"));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, one.as_str()),
            (ObservableKind::File, two.as_str()),
            (ObservableKind::File, three.as_str()),
        ],
    )
    .await;
    let mut tasks = Vec::new();
    for (id, state, delay_state) in [
        (
            ids[0],
            "delayed",
            json!({"held_back_by": "last_below", "step": 3}),
        ),
        (ids[1], "delayed", json!({"asked": 1})),
        (ids[2], "done", json!({"held_back_by": "others", "step": 0})),
    ] {
        let mut tx = db.begin().await.expect("begins");
        let task = ace_core::queue::enqueue(&mut tx, root, id, "xlmdeobfuscator")
            .await
            .expect("queues")
            .expect("a new task");
        tx.commit().await.expect("commits");
        sqlx::query(
            "UPDATE queue.tasks SET state = $2::queue.task_state, delay_state = $3,
                    first_delayed_at = now(), delays = 2, held_back_by = NULL,
                    held_back_step = NULL
             WHERE id = $1",
        )
        .bind(task.0)
        .bind(state)
        .bind(delay_state)
        .execute(db.pool())
        .await
        .expect("writes the old shape");
        tasks.push(task.0);
    }
    sqlx::raw_sql(&migration[start..])
        .execute(db.pool())
        .await
        .expect("moves them");
    // its mark, its step, its delay state, whether it has a first delay, and its delays
    type Moved = (
        Option<String>,
        Option<i32>,
        Option<serde_json::Value>,
        bool,
        i32,
    );
    let rows: Vec<Moved> = sqlx::query_as(
        "SELECT held_back_by, held_back_step, delay_state, first_delayed_at IS NOT NULL, delays
         FROM queue.tasks WHERE id = ANY($1) ORDER BY id",
    )
    .bind(&tasks)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(
        rows,
        [
            (Some("last_below".to_owned()), Some(3), None, false, 0),
            (None, None, Some(json!({"asked": 1})), true, 2),
            (
                None,
                None,
                Some(json!({"held_back_by": "others", "step": 0})),
                true,
                2
            ),
        ]
    );
}
