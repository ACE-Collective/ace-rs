use super::common::*;

/// The walk ace3's `recurse_tree` does: the file, what was added below it by any module, and no
/// further than that. A cycle ends, and a result with no rules has none.
#[tokio::test]
async fn a_file_finds_the_yara_rules_of_what_is_below_it() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (outer, zip, doc, sibling) = (hash("a"), hash("b"), hash("c"), hash("d"));
    let files: Vec<(ObservableKind, &str)> = [&outer, &zip, &doc, &sibling]
        .iter()
        .map(|value| (ObservableKind::File, value.as_str()))
        .collect();
    let (root, ids) = root_with(db, "test", &files).await;
    let (outer_id, zip_id, doc_id, sibling_id) = (ids[0], ids[1], ids[2], ids[3]);
    let yara = |rules: &[&str]| json!({"scan_results": rules.iter().map(|rule| json!({"rule": rule})).collect::<Vec<_>>()});

    add_result(
        db,
        root,
        outer_id,
        "email_analysis",
        json!({}),
        &[(zip_id, Some("a.zip")), (sibling_id, Some("b.txt"))],
    )
    .await;
    add_result(
        db,
        root,
        zip_id,
        "archive_analysis",
        json!({}),
        &[(doc_id, Some("a.zip.extracted/a.xlsm"))],
    )
    .await;
    add_result(
        db,
        root,
        outer_id,
        "yara_scan_results",
        yara(&["on_outer"]),
        &[],
    )
    .await;
    add_result(db, root, zip_id, "yara_scan_results", yara(&[]), &[]).await;
    add_result(
        db,
        root,
        doc_id,
        "yara_scan_results",
        yara(&["z_on_doc", "a_on_doc", "a_on_doc"]),
        &[],
    )
    .await;
    add_result(
        db,
        root,
        sibling_id,
        "yara_scan_results",
        yara(&["on_sibling"]),
        &[],
    )
    .await;

    let rules = |id| async move {
        tree::yara_rules_below(db.pool(), root, id)
            .await
            .expect("reads")
    };
    assert_eq!(rules(doc_id).await, ["a_on_doc", "z_on_doc"]);
    assert_eq!(rules(zip_id).await, ["a_on_doc", "z_on_doc"]);
    assert_eq!(rules(sibling_id).await, ["on_sibling"]);
    assert_eq!(
        rules(outer_id).await,
        ["a_on_doc", "on_outer", "on_sibling", "z_on_doc"]
    );

    // a file that contains its own ancestor ends the walk
    add_result(
        db,
        root,
        doc_id,
        "archive_analysis",
        json!({}),
        &[(zip_id, Some("a.xlsm.extracted/a.zip"))],
    )
    .await;
    assert_eq!(rules(doc_id).await, ["a_on_doc", "z_on_doc"]);
}

/// What a module that runs last reads of the tree on its lease: the observables of the types it
/// reads below its own, in the order they were added and each once, and its own observable's
/// results from the modules it depends on.
#[tokio::test]
async fn a_task_reads_what_is_below_its_observable_and_what_it_depends_on() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (email, zip, doc) = (hash("a"), hash("b"), hash("c"));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, email.as_str()),
            (ObservableKind::File, zip.as_str()),
            (ObservableKind::File, doc.as_str()),
            (ObservableKind::Url, "https://a.example/"),
            (ObservableKind::Url, "https://b.example/"),
            (ObservableKind::Fqdn, "a.example"),
            (ObservableKind::Url, "https://elsewhere.example/"),
        ],
    )
    .await;
    let (email_id, zip_id, doc_id) = (ids[0], ids[1], ids[2]);
    let (url_a, url_b, fqdn) = (ids[3], ids[4], ids[5]);
    add_result(
        db,
        root,
        email_id,
        "email_analyzer",
        json!({"first": true}),
        &[(zip_id, Some("a.zip")), (url_b, None)],
    )
    .await;
    add_result(
        db,
        root,
        zip_id,
        "archive",
        json!({}),
        &[(doc_id, Some("a.zip.extracted/a.doc"))],
    )
    .await;
    add_result(
        db,
        root,
        doc_id,
        "xlm",
        json!({}),
        &[(url_a, None), (fqdn, None), (url_b, None)],
    )
    .await;
    add_result(db, root, email_id, "yara", json!({}), &[]).await;

    let below = tree::observables_below(db.pool(), root, email_id, &[ObservableKind::Url])
        .await
        .expect("reads");
    let values: Vec<&str> = below.iter().map(|o| o.value.as_str()).collect();
    assert_eq!(values, ["https://a.example/", "https://b.example/"]);
    assert!(
        tree::observables_below(db.pool(), root, doc_id, &[ObservableKind::Fqdn])
            .await
            .expect("reads")
            .iter()
            .all(|o| o.value == "a.example")
    );
    let results = tree::results_of(db.pool(), root, email_id, &["email_analyzer", "archive"])
        .await
        .expect("reads");
    assert_eq!(
        results,
        [tree::DependencyResult {
            module: "email_analyzer".to_owned(),
            details: json!({"first": true}),
            error: None,
        }]
    );
}

/// What a module reads of where its observable came from (PLAN.md 7.5 batch 5): the modules
/// whose results added it, each once in the order of its first, and the tags of the observables
/// it's related to, none for a target the root doesn't hold.
#[tokio::test]
async fn a_task_reads_who_added_its_observable_and_its_relatives_tags() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hash = |c: &str| c.repeat(64);
    let (doc, stream, other, copy) = (hash("a"), hash("b"), hash("c"), hash("d"));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, doc.as_str()),
            (ObservableKind::File, stream.as_str()),
            (ObservableKind::File, copy.as_str()),
        ],
    )
    .await;
    let (doc_id, stream_id, copy_id) = (ids[0], ids[1], ids[2]);
    add_result(
        db,
        root,
        doc_id,
        "olevba_v1_2",
        json!({}),
        &[(stream_id, Some("a.doc.olevba/x"))],
    )
    .await;
    add_result(
        db,
        root,
        doc_id,
        "officeparser3",
        json!({}),
        &[(stream_id, Some("a.doc.officeparser/x"))],
    )
    .await;
    add_result(
        db,
        root,
        copy_id,
        "olevba_v1_2",
        json!({}),
        &[(stream_id, None)],
    )
    .await;
    assert_eq!(
        tree::added_by(db.pool(), root, stream_id)
            .await
            .expect("reads"),
        ["olevba_v1_2", "officeparser3"]
    );
    assert!(
        tree::added_by(db.pool(), root, doc_id)
            .await
            .expect("reads")
            .is_empty()
    );

    let mut tx = db.begin().await.expect("begins");
    tree::add_to_observable(
        &mut tx,
        root,
        doc_id,
        &serde_json::from_value(json!({"tags": ["microsoft_office", "ole"]})).expect("additions"),
    )
    .await
    .expect("tags");
    let mut related = ace_results::NewObservable::new(ObservableKind::File, stream.as_str());
    for target in [doc.as_str(), other.as_str()] {
        related.relationships.push(ace_results::Relationship::new(
            ace_results::RelationshipKind::ExtractedFrom,
            ace_results::ObservableRef::new(ObservableKind::File, target),
        ));
    }
    tree::upsert_observable(&mut tx, root, &related)
        .await
        .expect("relates");
    tx.commit().await.expect("commits");
    let tags = tree::related_tags(db.pool(), root, stream_id)
        .await
        .expect("reads");
    let tags: Vec<(&str, Vec<&str>)> = tags
        .iter()
        .map(|r| {
            (
                r.observable.value.as_str(),
                r.tags.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        tags,
        [
            (doc.as_str(), vec!["microsoft_office", "ole"]),
            (other.as_str(), vec![])
        ]
    );
}

/// A file's relationships and redirection reach the tree, and what a module adds to the
/// redirection lands on the file it redirects to, with its `yara_meta` tags on that file's path.
#[tokio::test]
async fn a_result_links_observables_and_adds_to_what_one_redirects_to() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let document = "aa".repeat(32);
    let part = "bb".repeat(32);
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, &document)]).await;
    let orchestrator = Orchestrator::new(Catalog::new(manifests()), modes());
    let mut tx = db.begin().await.expect("begins");
    tree::add_file(&mut tx, root, ids[0], "a.docx", &[])
        .await
        .expect("adds");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");

    // the archive module decomposes the document into a part that redirects to it
    let archiver = worker(&test_db, "archiver", &["archive"], Duration::from_secs(60)).await;
    let task = archiver.claim().await.expect("claims").expect("a task");
    let reference = json!({"type": "file", "value": document});
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &archiver,
            &task,
            &result(json!({
                "analysis_type": "archive_analysis",
                "schema_version": 1,
                "details": {},
                "files": [{
                    "path": "a.docx.extracted/word/document.xml",
                    "sha256": part,
                    "size": 1,
                    "relationships": [{"type": "extracted_from", "target": reference}],
                    "redirection": reference,
                }],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");

    let part_ref = ObservableRef::new(ObservableKind::File, part.as_str());
    let part_id = tree::find_observable(db.pool(), root, &part_ref)
        .await
        .expect("finds")
        .expect("is there");
    let document_ref = ObservableRef::new(ObservableKind::File, document.as_str());
    assert_eq!(
        tree::redirection(db.pool(), root, part_id)
            .await
            .expect("reads"),
        Some(document_ref)
    );

    // a module on the part sandboxes the document, as YARA does; the part stays as it was
    let task = archiver.claim().await.expect("claims").expect("a task");
    assert_eq!(task.observable.id, part_id);
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &archiver,
            &task,
            &result(json!({
                "analysis_type": "archive_analysis",
                "schema_version": 1,
                "details": {},
                "analyzed": {"yara_meta": ["seen=part"]},
                "redirected": {"directives": ["sandbox"], "yara_meta": ["seen=document"]},
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");

    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("exists");
    let on_document = &form["observables"][format!("file:{document}")];
    let on_part = &form["observables"][format!("file:{part}")];
    assert_eq!(on_document["directives"], json!({"sandbox": true}));
    assert_eq!(
        on_document["paths"]["a.docx"],
        json!({"seen=document": true})
    );
    assert_eq!(on_part["directives"], json!({}));
    assert_eq!(
        on_part["paths"]["a.docx.extracted/word/document.xml"],
        json!({"seen=part": true})
    );
    assert_eq!(
        on_part["relationships"],
        json!({format!("extracted_from file:{document}"): true})
    );
    assert_eq!(on_part["redirection"], json!(format!("file:{document}")));
}

/// PLAN.md 7.5 batch 8: a module that walks the tree reads it as it is, with the root's alert type,
/// what each result added under which path, the tasks still to finish and the files it reads; a
/// result adds to other observables in the root and drops what's for one the root doesn't hold; and
/// only a module that declares it changes its root's description and details.
#[tokio::test]
async fn a_task_walks_its_roots_tree_and_a_result_changes_others_and_its_root() {
    use ace_sdk::tree::TreeFiles;

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (email, body, big) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
    let (root, ids) = root_with(
        db,
        "test",
        &[
            (ObservableKind::File, email.as_str()),
            (ObservableKind::File, body.as_str()),
            (ObservableKind::File, big.as_str()),
            (ObservableKind::Url, "https://lure.example/x"),
            (ObservableKind::EmailConversation, "a@x|b@y"),
        ],
    )
    .await;
    let (email_id, body_id, big_id, url_id, conversation_id) =
        (ids[0], ids[1], ids[2], ids[3], ids[4]);
    add_result(
        db,
        root,
        email_id,
        "email_analysis",
        json!({}),
        &[
            (body_id, Some("email.rfc822.unknown_text_html_000")),
            (big_id, Some("email.rfc822.unknown_text_html_001")),
            (conversation_id, None),
        ],
    )
    .await;
    add_result(
        db,
        root,
        body_id,
        "url_extraction_analysis",
        json!({}),
        &[(url_id, None)],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(
        &mut tx,
        root,
        conversation_id,
        "email_conversation_frequency_analyzer",
    )
    .await
    .expect("queues");
    tx.commit().await.expect("commits");
    sqlx::query(
        "UPDATE analysis.roots SET origin = '{\"alert_type\": \"mailbox\", \"details\": {\"query\": \"q\"}}'
         WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("sets the origin");
    for (sha256, size) in [(&body, 10i64), (&big, 11)] {
        sqlx::query(
            "INSERT INTO store.objects (pool, sha256, size) VALUES ('alert_files', $1, $2)",
        )
        .bind(sha256)
        .bind(size)
        .execute(db.pool())
        .await
        .expect("records the object");
    }

    let files = TreeFiles {
        names_containing: &[".unknown_text_html"],
        max_size: 10,
        tagged: None,
    };
    let (view, wanted) = tree::tree_view(db.pool(), root, email_id, Some(files), &[])
        .await
        .expect("reads");
    assert_eq!(view.alert_type.as_deref(), Some("mailbox"));
    assert!(!view.truncated);
    assert_eq!(view.this().value, email);
    assert_eq!(view.observables.len(), 5);
    assert_eq!(
        wanted,
        [(1, body.clone())],
        "the body no larger than the limit"
    );
    assert_eq!(view.observables[1].size, Some(10));
    assert_eq!(
        view.observables[4].pending,
        ["email_conversation_frequency_analyzer"]
    );
    let email_result = view
        .result_of(0, "email_analysis")
        .expect("the email's result");
    assert_eq!(
        email_result
            .added
            .iter()
            .map(|a| (a.observable, a.path.as_deref()))
            .collect::<Vec<_>>(),
        [
            (1, Some("email.rfc822.unknown_text_html_000")),
            (2, Some("email.rfc822.unknown_text_html_001")),
            (4, None)
        ]
    );
    assert_eq!(
        view.search_up(3, |i| i == 0),
        Some(0),
        "the url came from the email"
    );

    // a result of the module that changes its root: crawl on the url, nothing for a url the root
    // doesn't hold, and the root's description and details
    // manifests()' two stubs share a type, which check_result's registry refuses
    let orchestrator = Orchestrator::new(
        Catalog::new([common::stubs::SETS_ROOT, ace_mod_archive::MANIFEST]),
        modes(),
    );
    let changes = json!({
        "analysis_type": "test_sets_root", "schema_version": 1, "details": {},
        "others": [
            {"observable": {"type": "url", "value": "https://lure.example/x"}, "additions": {"directives": ["crawl"]}},
            {"observable": {"type": "url", "value": "https://elsewhere.example/"}, "additions": {"tags": ["x"]}},
        ],
        "root": {"description": "ACE Mailbox Scanner Detection - hello", "details": {"email": {"subject": "hello"}}},
    });
    if let Err(e) = orchestrator.check_result("test_sets_root", &changes) {
        panic!("{} {:?}", e.error, e.fields);
    }
    // what a module adds to other observables is only what it declares
    let other = |additions: serde_json::Value| {
        json!({
            "analysis_type": "test_sets_root", "schema_version": 1, "details": {},
            "others": [{"observable": {"type": "url", "value": "https://lure.example/x"}, "additions": additions}],
        })
    };
    for (additions, why) in [
        (json!({"tags": ["y"]}), "the tag \"y\""),
        (
            json!({"directives": ["sandbox"]}),
            "the directive \"sandbox\"",
        ),
        (json!({"detections": [{"description": "d"}]}), "a detection"),
        (json!({"yara_meta": ["type=x"]}), "a yara_meta tag"),
        (
            json!({"relationships": [{"type": "related_to",
                                      "target": {"type": "url", "value": "https://lure.example/x"}}]}),
            "a relationship",
        ),
    ] {
        let refused = orchestrator
            .check_result("test_sets_root", &other(additions))
            .expect_err("refused");
        assert!(
            refused.error.contains(why) && refused.error.contains("ADDS_TO_OTHERS"),
            "{}",
            refused.error
        );
    }
    let refused = orchestrator
        .check_result(
            "archive",
            &json!({"analysis_type": "archive_analysis", "schema_version": 1, "details": {},
                    "others": [{"observable": {"type": "url", "value": "https://lure.example/x"},
                                "additions": {"directives": ["crawl"]}}]}),
        )
        .expect_err("refused");
    assert!(
        refused
            .error
            .contains("doesn't declare what it adds to other observables"),
        "{}",
        refused.error
    );
    let refused = orchestrator
        .check_result(
            "archive",
            &json!({"analysis_type": "archive_analysis", "schema_version": 1, "details": {},
                    "root": {"description": "no"}}),
        )
        .expect_err("refused");
    assert!(refused.error.contains("SETS_ROOT"), "{}", refused.error);

    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(&mut tx, root, email_id, "test_sets_root")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    let changer = worker(
        &test_db,
        "changer",
        &["test_sets_root"],
        Duration::from_secs(60),
    )
    .await;
    let task = changer.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(&mut tx, &changer, &task, &result(changes))
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let (description, origin): (String, serde_json::Value) =
        sqlx::query_as("SELECT description, origin FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads the root");
    assert_eq!(description, "ACE Mailbox Scanner Detection - hello");
    assert_eq!(
        origin,
        json!({"alert_type": "mailbox", "details": {"query": "q", "email": {"subject": "hello"}}})
    );
    let (view, _) = tree::tree_view(db.pool(), root, email_id, None, &[])
        .await
        .expect("reads");
    assert_eq!(view.observables[3].directives, ["crawl"]);
    assert_eq!(
        view.observables.len(),
        5,
        "nothing added for the url the root doesn't hold"
    );
}

/// PLAN.md decision 48: a result limits what analyzes an observable or a file it adds to modules it
/// declares, which then run on it whether the root's mode runs them or not, and nothing else does; a
/// second result adding the file without a limit doesn't lift it.
#[tokio::test]
async fn a_result_limits_what_analyzes_what_it_adds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let email = "a".repeat(64);
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, email.as_str())]).await;
    let orchestrator = Orchestrator::new(
        // two stubs that share a type would fail check_result's registry
        Catalog::new([
            common::stubs::SETS_ROOT,
            ace_mod_archive::MANIFEST,
            common::stubs::ALERT_ADDED_TO_EVENT,
        ]),
        modes(),
    );
    let container = "b".repeat(64);
    let limited = |limit: serde_json::Value| {
        json!({
            "analysis_type": "test_sets_root", "schema_version": 1, "details": {},
            "files": [{"path": "container.7z", "sha256": container, "size": 3,
                       "limit_modules": limit}],
            "observables": [{"type": "fqdn", "value": "limited.example",
                             "limit_modules": ["alert_added_to_event"]}],
        })
    };
    let changes = limited(json!(["alert_added_to_event"]));
    if let Err(e) = orchestrator.check_result("test_sets_root", &changes) {
        panic!("{} {:?}", e.error, e.fields);
    }
    // a name the module doesn't declare, and a module that declares none, are refused
    let refused = orchestrator
        .check_result("test_sets_root", &limited(json!(["archive"])))
        .expect_err("refused");
    assert!(
        refused.error.contains("\"archive\"") && refused.error.contains("LIMITS_ANALYSIS_TO"),
        "{}",
        refused.error
    );
    let refused = orchestrator
        .check_result(
            "archive",
            &json!({"analysis_type": "archive_analysis", "schema_version": 1, "details": {},
                    "observables": [{"type": "fqdn", "value": "x.example",
                                     "limit_modules": ["archive"]}]}),
        )
        .expect_err("refused");
    assert!(
        refused.error.contains("LIMITS_ANALYSIS_TO"),
        "{}",
        refused.error
    );

    let mut tx = db.begin().await.expect("begins");
    ace_core::queue::enqueue(&mut tx, root, ids[0], "test_sets_root")
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    let limiter = worker(
        &test_db,
        "limiter",
        &["test_sets_root"],
        Duration::from_secs(60),
    )
    .await;
    let task = limiter.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(&mut tx, &limiter, &task, &result(changes))
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let limits: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT value, limit_modules FROM analysis.observables
         WHERE root_id = $1 AND limit_modules <> '{}' ORDER BY value",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads the limits");
    assert_eq!(
        limits,
        [
            (container.clone(), strings(&["alert_added_to_event"])),
            (
                "limited.example".to_owned(),
                strings(&["alert_added_to_event"])
            ),
        ]
    );
    // the mode runs archive on a file, and not alert_added_to_event; on these two only
    // alert_added_to_event runs
    let tasks = tasks_of(db, root).await;
    let modules_on = |value: &str| {
        tasks
            .iter()
            .filter(|(_, v, _)| v == value)
            .map(|(module, _, _)| module.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(modules_on(&container), ["alert_added_to_event"]);
    assert_eq!(modules_on("limited.example"), ["alert_added_to_event"]);

    // another result adding the same file without a limit keeps it
    let mut tx = db.begin().await.expect("begins");
    let mut again = ace_results::NewObservable::new(ObservableKind::File, container.clone());
    again.tags = strings(&["again"]);
    tree::upsert_observable(&mut tx, root, &again)
        .await
        .expect("adds it again");
    tx.commit().await.expect("commits");
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT unnest(limit_modules) FROM analysis.observables WHERE root_id = $1 AND value = $2",
    )
    .bind(root)
    .bind(&container)
    .fetch_all(db.pool())
    .await
    .expect("reads the limit");
    assert_eq!(kept, ["alert_added_to_event"]);
}

/// PLAN.md decision 53: a result adds links to its root's own, each once, when its module declares
/// it may; another module's root links, and root links that change the description from a module
/// that may only add links, are refused.
#[tokio::test]
async fn a_result_adds_links_to_its_root_once_each() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, ids) = root_with(db, "test", &[(ObservableKind::File, &"a".repeat(64))]).await;
    let orchestrator = Orchestrator::new(
        Catalog::new([common::stubs::SETS_ROOT, ace_mod_archive::MANIFEST]),
        modes(),
    );
    let link = |n: u32| {
        json!({"url": format!("https://tickets.example/{n}"), "text": format!("Ticket {n}"),
                              "icon": "servicenow"})
    };
    let with_links = |links: Vec<serde_json::Value>| {
        json!({"analysis_type": "test_sets_root", "schema_version": 1, "details": {},
               "root": {"pivot_links": links}})
    };
    let refused = orchestrator
        .check_result(
            "archive",
            &json!({"analysis_type": "archive_analysis", "schema_version": 1, "details": {},
                    "root": {"pivot_links": [link(1)]}}),
        )
        .expect_err("refused");
    assert!(
        refused.error.contains("ADDS_ROOT_PIVOT_LINKS"),
        "{}",
        refused.error
    );
    sqlx::query(
        "UPDATE analysis.roots SET pivot_links = $2, description = 'as submitted' WHERE id = $1",
    )
    .bind(root)
    .bind(json!([link(1)]))
    .execute(db.pool())
    .await
    .expect("the submission's link");
    let land = |links: Vec<serde_json::Value>| {
        let orchestrator = &orchestrator;
        let test_db = &test_db;
        let changes = with_links(links);
        let on = ids[0];
        async move {
            if let Err(e) = orchestrator.check_result("test_sets_root", &changes) {
                panic!("{} {:?}", e.error, e.fields);
            }
            let db = test_db.db();
            let mut tx = db.begin().await.expect("begins");
            ace_core::queue::enqueue(&mut tx, root, on, "test_sets_root")
                .await
                .expect("queues");
            tx.commit().await.expect("commits");
            let linker = worker(
                test_db,
                "linker",
                &["test_sets_root"],
                Duration::from_secs(60),
            )
            .await;
            let task = linker.claim().await.expect("claims").expect("a task");
            let mut tx = db.begin().await.expect("begins");
            orchestrator
                .land_result(&mut tx, &linker, &task, &result(changes))
                .await
                .expect("lands");
            tx.commit().await.expect("commits");
        }
    };
    land(vec![link(1), link(2), link(2), link(3)]).await;
    let links = || async {
        let links: serde_json::Value =
            sqlx::query_scalar("SELECT pivot_links FROM analysis.roots WHERE id = $1")
                .bind(root)
                .fetch_one(db.pool())
                .await
                .expect("reads the root");
        links
            .as_array()
            .expect("a list")
            .iter()
            .map(|l| l["text"].as_str().unwrap_or_default().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(links().await, ["Ticket 1", "Ticket 2", "Ticket 3"]);
    // a later result's links join them once each, up to the root's bound
    // 100 more, 2 of them the root's already: the root keeps its bound
    let many: Vec<serde_json::Value> = (2..102).map(link).collect();
    sqlx::query("DELETE FROM queue.tasks WHERE root_id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("clears the first task");
    sqlx::query("DELETE FROM analysis.results WHERE root_id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("clears the first result");
    land(many).await;
    let kept = links().await;
    assert_eq!(kept.len(), ace_results::MAX_PIVOT_LINKS);
    assert_eq!(kept[..4], ["Ticket 1", "Ticket 2", "Ticket 3", "Ticket 4"]);
    let description: Option<String> =
        sqlx::query_scalar("SELECT description FROM analysis.roots WHERE id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("reads the root");
    assert_eq!(
        description.as_deref(),
        Some("as submitted"),
        "links alone leave the description"
    );
}

async fn idle(db: &ace_core::db::Db, root: uuid::Uuid) -> bool {
    ace_core::queue::root_is_idle(db, root)
        .await
        .expect("reads")
}

/// Runs the hooks task the root has queued, as `ace serve`'s hooks worker does.
async fn run_hooks(test_db: &TestDb, orchestrator: &Orchestrator) -> ace_core::hooks::Ran {
    let hooks = worker(
        test_db,
        "core/hooks",
        &[ace_core::hooks::HOOKS_MODULE],
        Duration::from_secs(60),
    )
    .await;
    let task = hooks.claim().await.expect("claims").expect("a hooks task");
    orchestrator.run_hooks(&hooks, &task).await.expect("runs")
}

#[tokio::test]
async fn the_hooks_run_when_a_pass_ends_and_what_they_do_is_in_the_tree() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = hooked(
        r#"
hooks:
  configuration_defined_tagging:
    tags: {evil_fqdn: alert, boring: fp}
  observable_modifier:
    rules:
      - name: evil below a yara match
        uuid: 0b4c3f86-2b1e-4d0e-9a51-6f0c1a6d1c11
        conditions:
          observable_types: [fqdn]
          value_pattern: '^evil\.'
          tree_conditions:
            - analysis_type: yara_scanner_v3_4
              details_match: {matches: '^evil_'}
        actions:
          add_tags: [evil_fqdn]
          set_display_value: the bad one
          limit_analysis: [rdap_analyzer]
"#,
    );
    let (root, _) = root_with(db, "hooks_test", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");

    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &scanner,
            &task,
            &result(json!({
                "analysis_type": "yara_scan_results",
                "schema_version": 1,
                "details": {"matches": ["evil_macro"]},
                "observables": [
                    {"type": "fqdn", "value": "evil.example.com"},
                    {"type": "fqdn", "value": "fine.example.com", "tags": ["boring"]},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    // nothing is left to run, so the hooks are, and the pass waits for them
    assert!(!idle(db, root).await);
    assert!(tasks_of(db, root).await.contains(&(
        ace_core::hooks::HOOKS_MODULE.to_owned(),
        EMAIL_SHA256.to_owned(),
        "queued".to_owned()
    )));

    // the rule matched, so the hooks run again once what it made eligible is done: RDAP, which the
    // mode doesn't run, since a limit takes the place of the mode's modules, as in ace3
    let first = run_hooks(&test_db, &orchestrator).await;
    assert!(first.effects.matched);
    assert!(!first.effects.detected);
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task = rdap
        .claim()
        .await
        .expect("claims")
        .expect("RDAP, by the limit");
    assert_eq!(task.observable.value, "evil.example.com");
    rdap.complete(task.id).await.expect("completes");
    assert!(!idle(db, root).await, "the hooks are queued again");

    // nothing more matches, so the tag's level makes a detection on the root, which makes it an alert
    let second = run_hooks(&test_db, &orchestrator).await;
    assert!(!second.effects.matched);
    assert!(second.effects.detected);
    assert_eq!(second.mode_changed_to.as_deref(), Some("correlation"));

    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    assert_eq!(
        form["root"]["detections"],
        json!({"tag evil_fqdn is configured to be alertable": [null]})
    );
    let evil = &form["observables"]["fqdn:evil.example.com"];
    assert_eq!(evil["tags"], json!({"evil_fqdn": true}));
    assert_eq!(
        evil["results"]["observable_modifier"],
        json!({
            "summary": "Applied 1 rule(s): evil below a yara match",
            "tags": {},
            "details": {"matched_rules": [{
                "name": "evil below a yara match",
                "uuid": "0b4c3f86-2b1e-4d0e-9a51-6f0c1a6d1c11",
                "actions_applied": {
                    "add_tags": ["evil_fqdn"],
                    "limit_analysis": ["rdap_analyzer"],
                    "set_display_value": "the bad one",
                },
            }]},
        })
    );
    assert!(
        form["observables"]["signature_id:0b4c3f86-2b1e-4d0e-9a51-6f0c1a6d1c11"].is_object(),
        "the rule's signature_id"
    );
    assert!(
        form["observables"]["fqdn:fine.example.com"]["results"]["observable_modifier"].is_null()
    );
    let (display_value, limit): (Option<String>, Vec<String>) = sqlx::query_as(
        "SELECT display_value, limit_modules FROM analysis.observables
         WHERE root_id = $1 AND value = 'evil.example.com'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(display_value.as_deref(), Some("the bad one"));
    assert_eq!(limit, ["rdap_analyzer"]);
    // the correlation mode runs RDAP on the other fqdn, and the hooks again at the end of that pass
    let tasks = tasks_of(db, root).await;
    assert!(
        tasks.contains(&(
            "rdap_analyzer".to_owned(),
            "fine.example.com".to_owned(),
            "queued".to_owned()
        )),
        "{tasks:?}"
    );
    let due: bool = sqlx::query_scalar("SELECT hooks_due FROM analysis.roots WHERE id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert!(due);
}

/// ace3's global `observable_exclusions` (its executor's `_process_observable_exclusions`): an
/// observable they name gets no task, and the observable modifier's rules don't evaluate it, while a
/// subdomain of it is analyzed as any other. ace3's defaults hold unless the overlay drops them.
#[tokio::test]
async fn a_globally_excluded_observable_gets_no_task_and_no_rule() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let hooked = hooked(
        r#"
hooks:
  observable_modifier:
    rules:
      - name: tag youtube
        uuid: 6a1e5a54-0d7f-4a77-8c3b-37d3c4fcbc09
        phase: pre
        conditions: {observable_types: [fqdn], value_pattern: 'youtube\.com$'}
        actions: {add_tags: [seen_by_a_rule]}
"#,
    );
    let rdap_mode = AnalysisMode {
        name: "hooks_rdap".to_owned(),
        module_groups: vec![
            "common".to_owned(),
            "yara".to_owned(),
            "correlation".to_owned(),
        ],
        enabled_modules: Vec::new(),
        disabled_modules: Vec::new(),
    };
    let orchestrator = Orchestrator::new(
        hooked.catalog().as_ref().clone(),
        hooked.modes().clone().with_mode(rdap_mode),
    )
    .with_hooks(hooked.hooks().clone());
    assert!(
        orchestrator.exclusions().excludes("fqdn", "youtube.com"),
        "ace3's defaults"
    );
    let rdap_and_tags = |root| async move {
        let rdap: Vec<String> = tasks_of(db, root)
            .await
            .into_iter()
            .filter(|(module, _, _)| module == "rdap_analyzer")
            .map(|(_, value, _)| value)
            .collect();
        let tagged: Vec<String> = sqlx::query_scalar(
            "SELECT value FROM analysis.observables
             WHERE root_id = $1 AND 'seen_by_a_rule' = ANY(tags) ORDER BY value",
        )
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("reads");
        (rdap, tagged)
    };
    let observables = [
        (ObservableKind::Fqdn, "youtube.com"),
        (ObservableKind::Fqdn, "www.youtube.com"),
    ];
    let (root, _) = root_with(db, "hooks_rdap", &observables).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    assert_eq!(
        rdap_and_tags(root).await,
        (
            vec!["www.youtube.com".to_owned()],
            vec!["www.youtube.com".to_owned()]
        ),
        "the excluded apex gets no task and no rule; its subdomain gets both"
    );

    // an overlay that drops ace3's entry analyzes it again
    let overlay = ace_sdk::Overlay::from_yaml("observable_exclusions: {exclude_youtube: null}")
        .expect("an overlay");
    let exclusions = ace_sdk::exclusions::Exclusions::from_section(&overlay.observable_exclusions)
        .expect("reads");
    let orchestrator = orchestrator.with_exclusions(exclusions);
    let (root, _) = root_with(db, "hooks_rdap", &observables).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let both = vec!["www.youtube.com".to_owned(), "youtube.com".to_owned()];
    let (mut rdap, tagged) = rdap_and_tags(root).await;
    rdap.sort();
    assert_eq!((rdap, tagged), (both.clone(), both));
}

#[tokio::test]
async fn a_pre_rule_acts_before_anything_is_queued_for_an_observable() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = hooked(
        r#"
hooks:
  observable_modifier:
    rules:
      - name: no rdap for the quiet one
        uuid: 6a1e5a54-0d7f-4a77-8c3b-37d3c4fcbc01
        phase: pre
        conditions: {observable_types: [fqdn], value_pattern: '^quiet\.'}
        actions: {exclude_analysis: [rdap_analyzer]}
      - name: drop what yara adds
        uuid: 6a1e5a54-0d7f-4a77-8c3b-37d3c4fcbc02
        phase: pre
        conditions:
          value_pattern: '^gone\.'
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent}]
        actions: {ignore: true}
      - name: a detection
        uuid: 6a1e5a54-0d7f-4a77-8c3b-37d3c4fcbc03
        phase: pre
        conditions: {value_pattern: '^loud\.'}
        actions: {add_detection_points: [a loud fqdn]}
"#,
    );
    // correlation's group runs RDAP; the mode's a detectable one
    let modes_with_rdap = AnalysisMode {
        name: "hooks_rdap".to_owned(),
        module_groups: vec![
            "common".to_owned(),
            "yara".to_owned(),
            "correlation".to_owned(),
        ],
        enabled_modules: Vec::new(),
        disabled_modules: Vec::new(),
    };
    let orchestrator = Orchestrator::new(
        orchestrator.catalog().as_ref().clone(),
        orchestrator.modes().clone().with_mode(modes_with_rdap),
    )
    .with_hooks(orchestrator.hooks().clone());
    let (root, _) = root_with(db, "hooks_rdap", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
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
                "details": {"matches": []},
                "observables": [
                    {"type": "fqdn", "value": "quiet.example.com"},
                    {"type": "fqdn", "value": "gone.example.com"},
                    {"type": "fqdn", "value": "plain.example.com"},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    assert_eq!(landed.mode_changed_to, None, "no pre rule detected yet");
    let rdap: Vec<String> = tasks_of(db, root)
        .await
        .into_iter()
        .filter(|(module, _, _)| module == "rdap_analyzer")
        .map(|(_, value, _)| value)
        .collect();
    assert_eq!(
        rdap,
        ["plain.example.com"],
        "excluded, and ignored with exclude_all"
    );
    let (ignored, directives): (bool, Vec<String>) = sqlx::query_as(
        "SELECT ignored, directives FROM analysis.observables
         WHERE root_id = $1 AND value = 'gone.example.com'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert!(ignored, "its only parent was the yara result");
    assert_eq!(directives, ["exclude_all"]);
    let held: bool = sqlx::query_scalar(
        "SELECT a.ignored FROM analysis.result_additions a
         JOIN analysis.observables o ON o.id = a.observable_id
         WHERE a.root_id = $1 AND o.value = 'gone.example.com'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert!(held, "the yara result no longer holds it");

    // a pre rule's detection on a later landing makes the root an alert at once
    let rdap_worker = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task = rdap_worker.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(
            &mut tx,
            &rdap_worker,
            &task,
            &result(json!({
                "analysis_type": "rdap_analysis",
                "schema_version": 1,
                "details": {},
                "observables": [{"type": "fqdn", "value": "loud.example.com"}],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    assert_eq!(landed.mode_changed_to.as_deref(), Some("correlation"));
    let (description, signature, family): (String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT d.description, d.signature_uuid, d.signature_family
             FROM analysis.detections d JOIN analysis.observables o ON o.id = d.observable_id
             WHERE d.root_id = $1 AND o.value = 'loud.example.com'",
        )
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    assert_eq!(description, "a loud fqdn");
    assert_eq!(
        signature.as_deref(),
        Some("6a1e5a54-0d7f-4a77-8c3b-37d3c4fcbc03")
    );
    assert_eq!(family.as_deref(), Some("observable_modifier"));
}

#[tokio::test]
async fn a_reset_reruns_a_module_and_the_hooks_end_once_nothing_new_matches() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = hooked(
        r#"
hooks:
  observable_modifier:
    rules:
      - name: rdap again
        uuid: 1c7b5d0e-6b55-4a42-b0e5-2f6e3c0d9a10
        conditions: {observable_types: [fqdn]}
        actions: {reset_analysis: [rdap_analyzer, archive], add_directives: [again]}
"#,
    );
    let orchestrator = Orchestrator::new(
        orchestrator.catalog().as_ref().clone(),
        orchestrator.modes().clone().with_mode(AnalysisMode {
            name: "hooks_rdap".to_owned(),
            module_groups: vec!["common".to_owned(), "correlation".to_owned()],
            enabled_modules: Vec::new(),
            disabled_modules: Vec::new(),
        }),
    )
    .with_hooks(orchestrator.hooks().clone());
    let (root, _) = root_with(db, "hooks_rdap", &[(ObservableKind::Fqdn, "x.example.com")]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    // RDAP ends with no result, ace3's "no analysis"
    let task = rdap.claim().await.expect("claims").expect("a task");
    rdap.complete(task.id).await.expect("completes");
    assert!(!idle(db, root).await);

    let ran = run_hooks(&test_db, &orchestrator).await;
    assert_eq!(
        ran.effects.requeued,
        [task.id],
        "only a module that ran is reset"
    );
    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    assert_eq!(
        form["observables"]["fqdn:x.example.com"]["results"]["observable_modifier"]["details"]["matched_rules"]
            [0]["actions_applied"],
        json!({"reset_analysis": ["rdap_analyzer"], "add_directives": ["again"]})
    );
    let task = rdap.claim().await.expect("claims").expect("RDAP again");
    rdap.complete(task.id).await.expect("completes");
    // the hooks run once more, match nothing new, and the pass ends
    let ran = run_hooks(&test_db, &orchestrator).await;
    assert!(!ran.effects.matched);
    assert!(idle(db, root).await);
}

#[tokio::test]
async fn a_failed_hooks_task_ends_the_pass_and_doesnt_run_again() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = hooked("hooks:\n  configuration_defined_tagging:\n    tags: {x: alert}\n");
    let (root, _) = root_with(db, "hooks_test", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    scanner.fail(task.id, "boom").await.expect("fails");
    let hooks = worker(
        &test_db,
        "core/hooks",
        &[ace_core::hooks::HOOKS_MODULE],
        Duration::from_secs(60),
    )
    .await;
    let task = hooks.claim().await.expect("claims").expect("a hooks task");
    hooks
        .fail(task.id, "the hooks failed")
        .await
        .expect("fails");
    assert!(idle(db, root).await, "the pass ends without them");
    assert!(hooks.claim().await.expect("claims").is_none());
}

/// A rule ace3 would log and skip is skipped, and the rules around it run (the owner's decision of
/// 2026-11-24): the overlay still parses, and the core still starts.
#[test]
fn the_hooks_skip_rules_ace3_would_skip() {
    let kept = |rule: &str| -> Vec<String> {
        let yaml = format!(
            "hooks:\n  observable_modifier:\n    rules:\n      - {rule}\n      - {{name: fine, uuid: fine}}\n"
        );
        let overlay = ace_sdk::Overlay::from_yaml(&yaml).expect("the overlay parses");
        let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
        let rules = hooks.rules().expect("the modifier is on");
        rules.rules().iter().map(|r| r.name.clone()).collect()
    };
    for bad in [
        "{name: a}",
        "{uuid: u, phase: later}",
        "{uuid: u, conditions: {value_pattern: '('}}",
        "{uuid: u, conditions: {observable_types: [nope]}}",
        "{uuid: u, conditions: {tree_conditions: [{observable_match: {size: x}}]}}",
        "{uuid: u, actions: {explode: true}}",
    ] {
        assert_eq!(kept(bad), ["fine"], "{bad}");
    }
    let long = format!(
        "{{uuid: u, conditions: {{value_pattern: '{}'}}}}",
        "a".repeat(1025)
    );
    assert_eq!(kept(&long), ["fine"]);
    // Python's patterns compile, look-around included
    assert_eq!(
        kept("{name: ahead, uuid: u, conditions: {value_pattern: '(?=x)'}}"),
        ["ahead", "fine"]
    );
    let many: String = (0..1001)
        .map(|i| format!("      - {{uuid: u{i}}}\n"))
        .collect();
    let overlay = ace_sdk::Overlay::from_yaml(&format!(
        "hooks:\n  observable_modifier:\n    rules:\n{many}"
    ))
    .expect("parses");
    let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
    assert_eq!(
        hooks.rules().expect("on").rules().len(),
        1000,
        "the first 1000"
    );
    // no section, and a section of disabled rules and no file, run nothing
    let none = ace_core::hooks::Hooks::from_section(&ace_sdk::hooks::HooksSection::default());
    assert!(none.names().is_empty());
    let off = ace_sdk::Overlay::from_yaml(
        "hooks:\n  observable_modifier:\n    rules:\n      - {uuid: u, enabled: false}\n",
    )
    .expect("parses");
    assert!(
        ace_core::hooks::Hooks::from_section(&off.hooks)
            .names()
            .is_empty()
    );
}

/// ace3's `rules_config_path`: the file's rules follow the overlay's, and a change to the file is taken
/// when it's read again, as ace3 watches it. A file that can't be read, or doesn't read as rules,
/// keeps the rules running.
#[tokio::test]
async fn the_rules_file_is_read_again_when_it_changes() {
    let errors = Errors::default();
    // this thread's alone: the test runs on a current-thread runtime
    let _logging =
        tracing::subscriber::set_default(tracing_subscriber::layer::SubscriberExt::with(
            tracing_subscriber::registry(),
            errors.clone(),
        ));
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("rules.yaml");
    let names = |hooks: &ace_core::hooks::Hooks| -> Vec<String> {
        let rules = hooks.rules().expect("on");
        rules.rules().iter().map(|r| r.name.clone()).collect()
    };
    let overlay = ace_sdk::Overlay::from_yaml(&format!(
        "hooks:\n  observable_modifier:\n    rules_file: {}\n    rules:\n      - {{name: inline, uuid: i}}\n",
        file.display()
    ))
    .expect("parses");
    // no file yet: the modifier is on, with the overlay's rules, and logs that it can't read it
    let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
    assert_eq!(names(&hooks), ["inline"]);
    let modifier = hooks.modifier().expect("on").clone();
    assert!(!modifier.reload().await, "still no file");

    assert!(errors.any("rules file can't be read"));
    std::fs::write(&file, "rules:\n  - {name: one, uuid: a}\n  - {name: bad}\n").expect("written");
    assert!(modifier.reload().await, "the file's rules are taken");
    assert!(
        errors.any("doesn't compile, so it is skipped"),
        "a skipped rule is logged at ERROR"
    );
    assert_eq!(names(&hooks), ["inline", "one"], "a clone sees the reload");
    assert!(
        !modifier.reload().await,
        "an unchanged file isn't compiled again"
    );

    std::fs::write(
        &file,
        "rules:\n  - {name: two, uuid: b}\n  - {name: dup, uuid: i}\n",
    )
    .expect("written");
    assert!(modifier.reload().await);
    assert_eq!(
        names(&hooks),
        ["inline", "two"],
        "a uuid the overlay has is skipped"
    );

    std::fs::write(&file, "rules: [not: yaml").expect("written");
    assert!(!modifier.reload().await);
    assert_eq!(names(&hooks), ["inline", "two"], "the rules running stay");
    assert!(errors.any("doesn't read, so the rules running stay"));
    std::fs::remove_file(&file).expect("removed");
    assert!(!modifier.reload().await);
    assert_eq!(names(&hooks), ["inline", "two"]);
}

/// A value ace3's observable class refuses isn't added, as ace3's `add_observable_by_spec` returns
/// None for it: a certificate's common name a module adds as an fqdn lands nowhere, nor do the
/// relationships to it, no module runs on it, and the rest of the result lands.
#[tokio::test]
async fn a_value_its_type_refuses_isnt_added_and_nothing_refers_to_it() {
    let records = common::Records::default();
    // this thread's alone: the test runs on a current-thread runtime
    let _logging = records.on_this_thread();
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = orchestrator();
    let (root, ids) = root_with(
        db,
        "correlation",
        &[(ObservableKind::Fqdn, "evil.example.com")],
    )
    .await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    let rdap = worker(
        &test_db,
        "rdap",
        &["rdap_analyzer"],
        Duration::from_secs(60),
    )
    .await;
    let task = rdap.claim().await.expect("claims").expect("a task");
    let refused = json!({"type": "fqdn", "value": "GTS Root R1"});
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &rdap,
            &task,
            &result(json!({
                "analysis_type": "test_stub",
                "schema_version": 1,
                "details": {"note": "x"},
                "analyzed": {"relationships": [{"type": "related_to", "target": refused}]},
                "observables": [
                    refused,
                    {"type": "fqdn", "value": "c2.example.com",
                     "relationships": [{"type": "related_to", "target": refused}]},
                    {"type": "hostname", "value": " HOST "},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");

    let stored: BTreeSet<(String, String)> = tree::observables(db.pool(), root)
        .await
        .expect("reads")
        .into_iter()
        .map(|o| (o.kind.to_string(), o.value))
        .collect();
    let pair = |k: &str, v: &str| (k.to_owned(), v.to_owned());
    assert_eq!(
        stored,
        BTreeSet::from([
            pair("fqdn", "c2.example.com"),
            pair("fqdn", "evil.example.com"),
            pair("hostname", "HOST"),
        ]),
        "the refused fqdn isn't there and the hostname is stripped"
    );
    let relationships: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.relationships WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts");
    assert_eq!(relationships, 0);
    assert!(
        !tasks_of(db, root)
            .await
            .iter()
            .any(|(_, value, _)| value == "GTS Root R1")
    );
    assert!(
        tree::relationships(db.pool(), root, ids[0])
            .await
            .expect("reads")
            .is_empty()
    );
    let logged = records.find("the observable isn't added: not a valid fqdn");
    let logged = logged.expect("the refusal is logged");
    assert_eq!(logged.level, tracing::Level::DEBUG);
    for (field, value) in [
        ("root", root.to_string()),
        ("module", "rdap_analyzer".to_owned()),
        ("observable_type", "fqdn".to_owned()),
        ("observable_value", "GTS Root R1".to_owned()),
    ] {
        assert_eq!(logged.fields.get(field), Some(&value), "{field}");
    }
}

/// The messages of the ERROR records a test's thread logs.
#[derive(Clone, Default)]
struct Errors(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl Errors {
    fn any(&self, text: &str) -> bool {
        self.0
            .lock()
            .expect("the records")
            .iter()
            .any(|m| m.contains(text))
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Errors {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        if *event.metadata().level() == tracing::Level::ERROR {
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0.lock().expect("the records").push(message.0);
        }
    }
}

/// PLAN.md 7.10 batch 6: SVS's hook, ace3's `svs_alert_tagger`, is one of the core's hooks, in the modes
/// that list its module, whatever the overlay's `hooks:` section says. What it judges and writes is
/// `ace-service`'s `svs_attribution_tests`, which run it through `Orchestrator::run_hooks`.
#[test]
fn the_svs_hook_runs_in_the_modes_that_list_its_module() {
    let hooks = ace_core::hooks::Hooks::none();
    assert!(hooks.names().is_empty());
    let modes = Modes::ace3();
    assert!(!hooks.run_in(&modes, "correlation"));
    let hooks = hooks.with_svs(ace_core::svs::attribution::HookConfig::default());
    assert_eq!(hooks.names(), ["svs_alert_tagger"]);
    assert!(hooks.run_in(&modes, "correlation"));
    for mode in ["analysis", "cli", "dispositioned", "email", "event"] {
        assert!(!hooks.run_in(&modes, mode), "{mode}");
    }
}
