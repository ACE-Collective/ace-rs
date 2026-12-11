use crate::common::*;

/// ace-service, ace-api and ace-gui turn their library tests off (each Cargo.toml's `[lib] test = false`,
/// PLAN.md 2.33), so a `#[cfg(test)]` module in their source would never run, as events.rs's didn't.
/// Their tests go in their test binaries.
#[test]
fn no_library_test_module_hides_where_library_tests_are_off() {
    let crates = ace_testkit::manifest_dir().join("..");
    for name in ["ace-service", "ace-api", "ace-gui"] {
        let manifest = std::fs::read_to_string(crates.join(name).join("Cargo.toml"))
            .expect("reads the manifest");
        assert!(manifest.contains("[lib]\ntest = false"), "{name}");
        let mut dirs = vec![crates.join(name).join("src")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("reads the source") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let source = std::fs::read_to_string(&path).expect("reads the source");
                    assert!(
                        !source.contains("#[cfg(test)]"),
                        "{} has a test module that never runs: move it to the crate's tests/",
                        path.display()
                    );
                }
            }
        }
    }
}

/// A user holding nothing to do with commands.
async fn no_commands(db: &Db) -> Actor {
    let id = UserId(Uuid::from_u128(0xC0));
    exists(db, &Holder::User(id)).await;
    user(id)
}

fn admin_username() -> String {
    format!("u{}", Uuid::from_u128(0xAD).simple())
}

pub(crate) async fn start_command_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let started = service
        .start_command(
            &actor,
            "ace yara scan --rules '/a b' \"<script>\"",
            Some(30),
        )
        .await
        .expect("starts");
    assert_eq!(started.run.state, CommandState::Queued);
    assert_eq!(started.run.command, "yara scan --rules '/a b' '<script>'");
    let id = started.run.id;
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "start_command".to_owned(),
            target: ("command".to_owned(), id.to_string()),
            before: None,
            after: Some(json!({
                "command": "yara scan --rules '/a b' '<script>'",
                "timeout_seconds": 30,
                "username": admin_username(),
            })),
            details: json!({}),
        }
    );

    // a line that isn't one, a timeout out of range, a key with no owner and a refusal have no row
    let ownerless = ApiKeyId(Uuid::from_u128(0xC1));
    exists(db, &Holder::ApiKey(ownerless)).await;
    grant(
        db,
        &Holder::ApiKey(ownerless),
        "cli",
        "execute",
        Effect::Allow,
    )
    .await;
    let rows = audit_rows(db).await.len();
    for line in ["", "ace", "-c /etc/x node list", "'open", "a\nb"] {
        assert!(
            matches!(
                service.start_command(&actor, line, None).await,
                Err(ServiceError::InvalidRequest(_))
            ),
            "{line:?}"
        );
    }
    for timeout in [0, 3601] {
        assert!(matches!(
            service.start_command(&actor, "--help", Some(timeout)).await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let key = Actor::ApiKey {
        id: ownerless,
        name: "triage".to_owned(),
        owner: None,
    };
    assert!(matches!(
        service.start_command(&key, "--help", None).await,
        Err(ServiceError::Forbidden(_))
    ));
    assert!(matches!(
        service.start_command(&no_commands(db).await, "--help", None).await,
        Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "cli:execute"
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn cancel_command_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let id = service
        .start_command(&actor, "--help", None)
        .await
        .expect("starts")
        .run
        .id;
    let cancelled = service.cancel_command(&actor, id).await.expect("cancels");
    assert_eq!(cancelled.run.state, CommandState::Cancelled);
    assert_eq!(
        cancelled.run.error.as_deref(),
        Some("cancelled before a pool took it")
    );
    assert_eq!(
        cancelled.run.cancelled_by.map(|by| by.id),
        Some(Uuid::from_u128(0xAD).to_string())
    );
    assert!(cancelled.run.finished_at.is_some());
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "cancel_command".to_owned(),
            target: ("command".to_owned(), id.to_string()),
            before: Some(json!({"state": "queued", "cancel_requested": false})),
            after: Some(json!({"state": "cancelled", "cancel_requested": true})),
            details: json!({"command": "--help"}),
        }
    );

    // a running command is asked to stop once, with a row; asking again changes nothing
    let running = service
        .start_command(&actor, "--version", None)
        .await
        .expect("starts")
        .run
        .id;
    let worker =
        ace_core::commands::CommandWorker::new(db.clone(), "test/w", Duration::from_secs(30));
    // the oldest is claimed first, and earlier tests here left theirs queued
    while worker.claim().await.expect("claims").expect("a command").id != running {}
    let asked = service.cancel_command(&actor, running).await.expect("asks");
    assert_eq!(
        (asked.run.state, asked.run.cancel_requested),
        (CommandState::Running, true)
    );
    let row = last_audit(db).await;
    assert_eq!(
        row.before,
        Some(json!({"state": "running", "cancel_requested": false}))
    );
    assert_eq!(
        row.after,
        Some(json!({"state": "running", "cancel_requested": true}))
    );
    let rows = audit_rows(db).await.len();
    service
        .cancel_command(&actor, running)
        .await
        .expect("changes nothing");
    assert!(
        worker.report(running, "", false).await.expect("reports"),
        "the pool learns"
    );

    // one that has ended, no such command and a refusal have no row
    assert!(matches!(
        service.cancel_command(&actor, id).await,
        Err(ServiceError::Conflict(_))
    ));
    assert!(matches!(
        service.cancel_command(&actor, i64::MAX).await,
        Err(ServiceError::NotFound(_))
    ));
    assert!(matches!(
        service
            .cancel_command(&no_commands(db).await, running)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// The command line as ace3's `parse_command` takes it: split as a shell would, `ace` dropped, and no
/// leading option but help or version.
#[test]
fn a_command_line_splits_as_a_shell_would() {
    for (line, words) in [
        ("--help", vec!["--help"]),
        ("ace --help", vec!["--help"]),
        (
            "  ace   yara scan --json 'a b' \"c d\"",
            vec!["yara", "scan", "--json", "a b", "c d"],
        ),
        ("-V", vec!["-V"]),
        ("schema check\tx.json", vec!["schema", "check", "x.json"]),
    ] {
        assert_eq!(
            ace_service::parse_command(line).expect(line),
            words,
            "{line:?}"
        );
    }
    let long = "x".repeat(ace_service::MAX_COMMAND_CHARS + 1);
    let many = "x ".repeat(ace_service::MAX_COMMAND_WORDS + 1);
    for line in [
        "",
        "  ",
        "ace",
        "-c x",
        "--config=x",
        "'x",
        "x\0y",
        "x\ny",
        &long,
        &many,
    ] {
        assert!(
            matches!(
                ace_service::parse_command(line),
                Err(ServiceError::InvalidRequest(_))
            ),
            "{line:?}"
        );
    }
}

/// The runs read under `cli:execute`, newest first a page at a time, and one with its output; the core
/// keeps what a pool reports, bounded, and its end; the reaper ends what nothing will finish.
#[tokio::test]
async fn commands_are_read_with_their_output_and_reaped_when_nothing_finishes_them() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let mut ids = Vec::new();
    for n in 0..3 {
        ids.push(
            service
                .start_command(&actor, &format!("--help {n}"), Some(60))
                .await
                .expect("starts")
                .run
                .id,
        );
    }
    let page = service
        .commands(&actor, Some(2), None)
        .await
        .expect("lists");
    assert_eq!(
        page.commands.iter().map(|run| run.id).collect::<Vec<_>>(),
        [ids[2], ids[1]]
    );
    assert_eq!(page.next, Some(ids[1]));
    let page = service
        .commands(&actor, Some(2), page.next)
        .await
        .expect("lists");
    assert_eq!(
        page.commands.iter().map(|run| run.id).collect::<Vec<_>>(),
        [ids[0]]
    );
    assert_eq!(page.next, None);
    for limit in [0, 201] {
        assert!(matches!(
            service.commands(&actor, Some(limit), None).await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let outsider = no_commands(db).await;
    assert!(matches!(
        service.commands(&outsider, None, None).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.command(&outsider, ids[0]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.command(&actor, i64::MAX).await,
        Err(ServiceError::NotFound(_))
    ));

    // a pool claims the oldest, its clock starting then, and its output is text with NUL as U+FFFD
    let worker =
        ace_core::commands::CommandWorker::new(db.clone(), "test/w", Duration::from_secs(30));
    let claimed = worker.claim().await.expect("claims").expect("a command");
    assert_eq!(
        (claimed.id, claimed.argv.clone()),
        (ids[0], vec!["--help".to_owned(), "0".to_owned()])
    );
    assert!(claimed.deadline_in <= Duration::from_secs(60));
    assert!(claimed.deadline_in > Duration::from_secs(55));
    assert!(
        !worker
            .report(ids[0], "<b>so far</b>\0", false)
            .await
            .expect("reports")
    );
    let read = service.command(&actor, ids[0]).await.expect("reads");
    assert_eq!(read.run.state, CommandState::Running);
    assert_eq!(read.output, "<b>so far</b>\u{fffd}");
    let deadline = read.run.deadline_at.expect("a deadline");
    assert_eq!(
        deadline - read.run.started_at.expect("started"),
        chrono::Duration::seconds(60)
    );
    let other =
        ace_core::commands::CommandWorker::new(db.clone(), "test/other", Duration::from_secs(30));
    assert!(
        other.report(ids[0], "not mine", false).await.is_err(),
        "only its holder reports"
    );
    worker
        .end(
            ids[0],
            CommandState::Completed,
            Some(0),
            None,
            "all of it",
            false,
        )
        .await
        .expect("ends");
    let read = service.command(&actor, ids[0]).await.expect("reads");
    assert_eq!(
        (read.run.state, read.run.exit_code),
        (CommandState::Completed, Some(0))
    );
    assert_eq!(read.output, "all of it");
    assert!(
        worker
            .end(ids[0], CommandState::Failed, None, Some("again"), "", false)
            .await
            .is_err()
    );

    // a running command whose lease ran out and a queued one past its timeout are abandoned
    let claimed = worker.claim().await.expect("claims").expect("a command");
    sqlx::query(
        "UPDATE queue.commands SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(claimed.id)
    .execute(db.pool())
    .await
    .expect("expires the lease");
    sqlx::query("ALTER TABLE queue.commands DISABLE TRIGGER commands_keep_their_record")
        .execute(db.pool())
        .await
        .expect("lets the test age the row");
    sqlx::query(
        "UPDATE queue.commands SET created_at = now() - interval '2 minutes' WHERE id = $1",
    )
    .bind(ids[2])
    .execute(db.pool())
    .await
    .expect("ages it");
    sqlx::query("ALTER TABLE queue.commands ENABLE TRIGGER commands_keep_their_record")
        .execute(db.pool())
        .await
        .expect("restores the trigger");
    let reaped = ace_core::commands::reap_commands(db).await.expect("reaps");
    assert_eq!((reaped.unreported, reaped.untaken), (1, 1));
    for (id, why) in [
        (
            claimed.id,
            "its pool stopped reporting on it before it ended",
        ),
        (ids[2], "no pool took it within its timeout"),
    ] {
        let read = service.command(&actor, id).await.expect("reads");
        assert_eq!(read.run.state, CommandState::Abandoned);
        assert_eq!(read.run.error.as_deref(), Some(why));
    }
    assert!(
        worker.report(claimed.id, "late", false).await.is_err(),
        "its lease is gone"
    );

    // an ended run's record doesn't change
    let changed = sqlx::query("UPDATE queue.commands SET state = 'queued' WHERE id = $1")
        .bind(ids[0])
        .execute(db.pool())
        .await;
    assert!(changed.is_err(), "an ended command stays ended");
}

fn graph_observable(id: i64, kind: &str, value: &str) -> AlertObservable {
    AlertObservable {
        id,
        kind: kind.to_owned(),
        value: value.to_owned(),
        time: None,
        tags: Vec::new(),
        directives: Vec::new(),
        exclude_modules: Vec::new(),
        redirection: None,
        display_type: None,
        display_value: None,
        ignored: false,
        files: Vec::new(),
        file_type: None,
        relationships: Vec::new(),
        results: Vec::new(),
        failed: Some(Vec::new()),
        added_by: None,
        added_at: None,
        detections: Vec::new(),
    }
}

fn graph_result(id: i64, module: &str) -> ModuleResult {
    ModuleResult {
        id,
        module: module.to_owned(),
        analysis_type: module.to_owned(),
        schema_version: 1,
        summary: None,
        error: None,
        tags: Vec::new(),
        details: serde_json::json!({}),
        created_at: chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time"),
        cached_at: None,
        pivot_links: Vec::new(),
    }
}

fn graph_tree(
    observables: Vec<AlertObservable>,
    top: Vec<i64>,
    additions: &[(i64, i64)],
) -> AlertTree {
    let at = chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time");
    AlertTree {
        alert: Alert {
            summary: AlertSummary {
                id: uuid::Uuid::from_u128(0x513),
                title: "<img src=x onerror=alert(1)>".to_owned(),
                analysis_mode: "correlation".to_owned(),
                event_time: None,
                event_time_source: "unset".to_owned(),
                created_at: at,
                alerted_at: at,
                disposition: None,
                dispositioned_at: None,
                dispositioned_by: None,
                submitted_by: None,
                analysis: AnalysisState::Complete,
                queue: "default".to_owned(),
                tags: Vec::new(),
                svs: None,
                owner: None,
                owned_at: None,
                comments: None,
            },
            observables: i64::try_from(observables.len()).expect("a count"),
            files: 0,
            detections: 0,
            pivot_links: Vec::new(),
        },
        observables,
        top,
        additions: additions
            .iter()
            .map(|&(result, observable)| Addition { result, observable })
            .collect(),
        root_detections: Vec::new(),
        truncated: false,
        origin: serde_json::Value::Null,
    }
}

/// The email of 2.30, in small: the email, its result, what that added, the archive's result, a
/// relationship and tags.
fn email_graph_tree() -> AlertTree {
    let mut email = graph_observable(1, "file", "aa");
    email.files.push(AlertFile {
        path: "email.rfc822".to_owned(),
        yara_meta: Vec::new(),
        role: None,
    });
    email.results.push(graph_result(10, "email_analyzer"));
    let mut zip = graph_observable(2, "file", "bb");
    zip.files.push(AlertFile {
        path: "email.rfc822.parts/invoice.zip".to_owned(),
        yara_meta: Vec::new(),
        role: None,
    });
    zip.tags = vec!["<b>email.attachment</b>".to_owned()];
    zip.relationships.push(Relationship {
        kind: "extracted_from".to_owned(),
        target_type: "file".to_owned(),
        target_value: "aa".to_owned(),
    });
    let mut archive = graph_result(11, "archive");
    archive.tags = vec!["<b>email.attachment</b>".to_owned()];
    zip.results.push(archive);
    let domain = graph_observable(3, "fqdn", "example.com");
    // a relationship to something that isn't in the alert draws nothing
    let mut orphan = graph_observable(4, "url", "https://example.com/");
    orphan.relationships.push(Relationship {
        kind: "related_to".to_owned(),
        target_type: "fqdn".to_owned(),
        target_value: "elsewhere.example".to_owned(),
    });
    graph_tree(
        vec![email, zip, domain, orphan],
        vec![1],
        &[(10, 2), (10, 3), (10, 2), (11, 1)],
    )
}

#[test]
fn a_graph_has_the_alert_its_observables_results_tags_and_relationships() {
    let graph = graph_of(&email_graph_tree(), MAX_GRAPH_NODES, MAX_GRAPH_EDGES);
    let nodes: Vec<(&str, &str, &str)> = graph
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.kind.as_str(), n.label.as_str()))
        .collect();
    assert_eq!(
        nodes,
        [
            ("alert", "alert", "<img src=x onerror=alert(1)>"),
            ("o1", "observable", "file: email.rfc822"),
            ("r10", "result", "email_analyzer"),
            ("o2", "observable", "file: email.rfc822.parts/invoice.zip"),
            ("o3", "observable", "fqdn: example.com"),
            ("t0", "tag", "<b>email.attachment</b>"),
            ("r11", "result", "archive"),
            ("o4", "observable", "url: https://example.com/"),
        ]
    );
    assert_eq!(graph.nodes[1].observable, Some(1));
    assert_eq!(graph.nodes[2].result, Some(10));
    let edges: Vec<(&str, &str, &str, Option<&str>)> = graph
        .edges
        .iter()
        .map(|e| {
            (
                e.from.as_str(),
                e.to.as_str(),
                e.kind.as_str(),
                e.relationship.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        edges,
        [
            ("alert", "o1", "observed", None),
            ("o1", "r10", "analyzed", None),
            ("r10", "o2", "added", None),
            ("r10", "o3", "added", None),
            ("o2", "t0", "tagged", None),
            ("o2", "r11", "analyzed", None),
            ("r11", "t0", "tagged", None),
            // the archive's result names the email again: an edge back, not a second node
            ("r11", "o1", "added", None),
            ("o2", "o1", "related", Some("extracted_from")),
        ]
    );
    assert!(!graph.truncated);
    assert_eq!(graph.note, None);
}

#[test]
fn a_graph_past_its_bounds_keeps_what_is_nearest_the_alert_and_says_so() {
    let graph = graph_of(&email_graph_tree(), 4, 3);
    let ids: Vec<&str> = graph.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, ["alert", "o1", "r10", "o2"]);
    assert_eq!(graph.edges.len(), 3);
    for edge in &graph.edges {
        assert!(ids.contains(&edge.from.as_str()) && ids.contains(&edge.to.as_str()));
    }
    assert!(graph.truncated);
    assert_eq!(
        graph.note.as_deref(),
        Some(
            "The graph was cut short: it shows 4 of 8 nodes and 3 of 9 edges, those nearest the alert."
        )
    );

    let mut cut = email_graph_tree();
    cut.truncated = true;
    let graph = graph_of(&cut, MAX_GRAPH_NODES, MAX_GRAPH_EDGES);
    assert!(graph.truncated);
    assert_eq!(
        graph.note.as_deref(),
        Some("The alert has more than 5000 observables, and this has the first 5000.")
    );
}

#[test]
fn a_long_label_is_cut_and_every_observable_is_in_the_graph() {
    let long = "a".repeat(200);
    // nothing added these, and neither is the submission's: each still has its node
    let graph = graph_of(
        &graph_tree(
            vec![
                graph_observable(1, "fqdn", &long),
                graph_observable(2, "ip", "192.0.2.1"),
            ],
            vec![],
            &[],
        ),
        MAX_GRAPH_NODES,
        MAX_GRAPH_EDGES,
    );
    assert_eq!(graph.nodes.len(), 3);
    let label = &graph.nodes[1].label;
    assert_eq!(label.chars().count(), MAX_LABEL_CHARS);
    assert!(label.starts_with("fqdn: aaa") && label.ends_with('…'));
    assert!(graph.edges.is_empty());
}
