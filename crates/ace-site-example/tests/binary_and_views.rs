use crate::common::*;

/// PLAN.md decision 25: the site's binary lists its file role beside ace3's, and a result naming it
/// reads once the binary's list is installed, while one naming a role no binary lists doesn't.
#[test]
fn the_site_binary_lists_its_file_roles() {
    let roles = ace_site_example::app().roles().expect("a valid list");
    assert!(roles.contains(&ace_site_example::TICKET_EXPORT));
    assert!(roles.contains(&ace_results::FileRole::EMAIL_ATTACHMENT));
    let duplicate = ace_site_example::app().file_roles(&[ace_results::FileRole::EMAIL]);
    assert!(duplicate.roles().is_err());
    ace_results::install_roles(ace_site_example::FILE_ROLES).expect("installs");
    let read: ace_results::FileRole =
        serde_json::from_value(json!("example.ticket_export")).expect("the site's role reads");
    assert_eq!(read, ace_site_example::TICKET_EXPORT);
    assert!(serde_json::from_value::<ace_results::FileRole>(json!("example.nothing")).is_err());
}

/// PLAN.md decision 31: the site's binary lists its directive beside ace3's, so the service `ace serve`
/// builds from it offers and takes it, while ace-rs's own binary doesn't; a directive with a built-in's name
/// or a bad name is refused.
#[test]
fn the_site_binary_lists_its_directives() {
    let site = ace_site_example::app()
        .directive_list()
        .expect("a valid list");
    assert!(site.contains("example_ticket_history"));
    assert_eq!(
        site.get("example_ticket_history"),
        Some(&ace_site_example::TICKET_HISTORY)
    );
    let ace_rs = ace::app().directive_list().expect("a valid list");
    assert!(!ace_rs.contains("example_ticket_history"));
    assert_eq!(site.len(), ace_rs.len() + 1);
    assert!(ace_rs.names().all(|name| site.contains(name)));
    let names: Vec<&str> = site.names().collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "in name order");
    let duplicate = ace_site_example::app().directives(&[ace_sdk::directives::Directive::new(
        "crawl",
        "crawl it again",
    )]);
    assert!(duplicate.directive_list().is_err());
    let bad =
        ace_site_example::app().directives(&[ace_sdk::directives::Directive::new("Bad Name", "x")]);
    assert!(bad.directive_list().is_err());
}

/// PLAN.md 5.9: the site's binary list names its analysis view, so its GUI draws the ticket lookup's
/// results with the site's template, beside the open-source views, and every module has one.
#[test]
fn the_site_binary_draws_its_results_with_its_own_view() {
    let app = ace_site_example::app();
    assert_eq!(app.modules_without_a_view(), []);
    let drawn = app.views().draw(
        "example_ticket_analysis",
        1,
        &json!({"tickets": ["TICKET-<b>.example.com"]}),
    );
    assert_eq!(drawn.fallback, None);
    let html = drawn.html.as_str();
    assert!(html.contains("<h3>Tickets</h3>"), "{html}");
    assert!(
        html.contains("<li>TICKET-&#60;b&#62;.example.com</li>"),
        "{html}"
    );
    // the open-source views are still there
    assert!(app.views().has("email_analysis", 1));

    // and its observable action joins the open-source ones, on its own type only
    let names: Vec<&str> = app.actions().names().collect();
    assert_eq!(
        names,
        [
            "file_download_as_zip",
            "add_comment",
            "add_directive",
            "example_open_ticket",
            "example_ticket_history"
        ]
    );
    let ticket = |kind: &str| ace_service::AlertObservable {
        id: 7,
        kind: kind.to_owned(),
        value: "TICKET-a b/<c>".to_owned(),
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
    };
    let links = app.actions().links(Uuid::nil(), &ticket("example_ticket"));
    let hrefs: Vec<&str> = links.iter().map(|l| l.href.as_str()).collect();
    assert_eq!(
        hrefs,
        [
            "/alerts/00000000-0000-0000-0000-000000000000/observables/7/comment",
            "/alerts/00000000-0000-0000-0000-000000000000/observables/7/directives",
            "https://tickets.example.com/ticket/TICKET-a%20b%2F%3Cc%3E",
            // decision 60: the form with the site's directive ticked
            "/alerts/00000000-0000-0000-0000-000000000000/observables/7/directives?directive=example_ticket_history",
        ]
    );
    assert_eq!(app.actions().links(Uuid::nil(), &ticket("fqdn")).len(), 2);
}

/// The owner's UI direction of 2026-11-15: the site's binary list names its alert summary, so its GUI
/// draws the top of a ticket alert's page with the site's template, as an ace3 integration adds an
/// alert template for its alert type, beside the open-source summaries.
#[test]
fn the_site_binary_draws_its_alert_type_s_summary() {
    let app = ace_site_example::app();
    let summaries = app.alert_summaries();
    assert_eq!(
        summaries.types().collect::<Vec<_>>(),
        ["example - ticket", "hunter", "mailbox"],
        "the site's beside the open-source ones"
    );
    // a type is the site's when it is the registered one, or starts with it and ` - `
    assert_eq!(
        summaries.chosen("example - ticket - vip"),
        Some("example - ticket")
    );
    assert_eq!(summaries.chosen("example - tickets"), None);
    assert_eq!(summaries.chosen("hunter - splunk"), Some("hunter"));

    let at = chrono::Utc::now();
    let tree = |origin: serde_json::Value, ticket: Option<&str>| ace_service::AlertTree {
        alert: ace_service::Alert {
            summary: ace_service::AlertSummary {
                id: Uuid::nil(),
                title: "a ticket alert".to_owned(),
                analysis_mode: "correlation".to_owned(),
                event_time: None,
                event_time_source: "unset".to_owned(),
                created_at: at,
                alerted_at: at,
                disposition: None,
                dispositioned_at: None,
                dispositioned_by: None,
                submitted_by: None,
                analysis: ace_service::AnalysisState::Complete,
                queue: "default".to_owned(),
                tags: Vec::new(),
                svs: None,
                owner: None,
                owned_at: None,
                comments: None,
            },
            observables: 1,
            files: 0,
            detections: 0,
            pivot_links: Vec::new(),
        },
        observables: ticket
            .map(|value| ace_service::AlertObservable {
                id: 1,
                kind: "example_ticket".to_owned(),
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
            })
            .into_iter()
            .collect(),
        top: vec![1],
        additions: Vec::new(),
        root_detections: Vec::new(),
        truncated: false,
        origin,
    };
    let draw = |tree: &ace_service::AlertTree| {
        let alert_type = tree.alert_type().unwrap_or_default().to_owned();
        summaries.draw(&ace_gui::SummaryInput::new(&alert_type, &tree.origin, tree))
    };
    let ticket = tree(
        json!({"alert_type": "example - ticket - vip", "details": {"ticket_queue": "<b>SOC</b> tier 2"}}),
        Some("TICKET-<i>7</i>"),
    );
    let drawn = draw(&ticket).expect("the site's summary");
    assert_eq!(drawn.alert_type, "example - ticket");
    let html = drawn.html.as_str();
    assert!(
        html.contains("<dt>Ticket queue</dt><dd>&#60;b&#62;SOC&#60;/b&#62; tier 2</dd>")
            && html.contains("<dt>Ticket</dt><dd>TICKET-&#60;i&#62;7&#60;/i&#62;</dd>"),
        "{html}"
    );
    // an alert of the type that names no ticket queue, and an alert of another type, have the page's
    // default: the site's summary says nothing of them
    assert!(draw(&tree(json!({"alert_type": "example - ticket"}), None)).is_none());
    assert!(
        draw(&tree(
            json!({"alert_type": "manual", "details": {"ticket_queue": "q"}}),
            None
        ))
        .is_none()
    );
}

#[test]
fn the_site_binary_exports_its_types_schemas() {
    let dir = tempfile::tempdir().expect("a directory");
    let output = Command::new(env!("CARGO_BIN_EXE_example-ace"))
        .args(["schema", "export"])
        .arg(dir.path())
        .output()
        .expect("ace runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(dir.path().join("example_ticket_analysis.v1.schema.json"))
        .expect("the site's analysis type has a schema");
    let schema: Value = serde_json::from_str(&text).expect("JSON");
    let kinds = schema["$defs"]["ObservableKind"]["enum"]
        .as_array()
        .expect("the observable types");
    assert!(kinds.contains(&json!("example_ticket")), "{kinds:?}");
    assert!(kinds.contains(&json!("fqdn")));
    // the open-source modules' types are there too
    assert!(dir.path().join("rdap_analysis.v1.schema.json").exists());
}

/// PLAN.md 5.4's first admin, through a site's own binary, so the command comes with `ace-app` and a site
/// lists nothing for it. `ACE_RS_LOG=trace`, so that what isn't in the log isn't there at any level.
#[tokio::test]
async fn an_operator_makes_the_first_admin_with_the_sites_binary() {
    use std::io::Write;

    let test_db = TestDb::new().await;
    let url = database_url(test_db.name());
    let ace = |args: &[&str], stdin: Option<&str>| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_example-ace"))
            .args(["user", "create-first"])
            .args(args)
            .env("ACE_RS_DATABASE_URL", &url)
            .env("ACE_RS_LOG", "trace")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("ace runs");
        let mut pipe = child.stdin.take().expect("a pipe");
        if let Some(text) = stdin {
            pipe.write_all(text.as_bytes()).expect("writes");
        }
        drop(pipe);
        let output = child.wait_with_output().expect("ace ends");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let service = ace_service::Service::new(
        test_db.db().clone(),
        ace_core::orchestrator::Orchestrator::new(
            ace_core::eligibility::Catalog::new([]),
            ace_core::modes::Modes::ace3(),
        ),
    );

    // A generated password, printed once on standard output.
    let (code, stdout, stderr) = ace(&["Root"], None);
    assert_eq!(code, Some(0), "{stderr}");
    let password = stdout
        .lines()
        .find_map(|line| line.strip_prefix("password (shown once): "))
        .expect("the password");
    assert_eq!(password.len(), 48, "{stdout}");
    assert!(stderr.contains("service.users"), "it logged: {stderr}");
    assert!(!stderr.contains(password), "the log holds the password");
    assert!(!stderr.contains("$argon2id$"), "the log holds the hash");
    let session = service
        .login("root", ace_service::Password::new(password), None)
        .await
        .expect("the printed password logs in");
    assert!(
        service
            .allowed(&session.actor, &ace_service::ALERT_WRITE)
            .await
            .expect("checks"),
        "it holds everything"
    );

    // A user exists, so a second is refused, with no password printed and nobody added.
    let (code, stdout, stderr) = ace(&["other"], None);
    assert_eq!(code, Some(1), "{stderr}");
    assert_eq!(stdout, "");
    assert!(stderr.contains("needs forcing"), "{stderr}");
    assert!(
        service
            .login("other", ace_service::Password::new(password), None)
            .await
            .is_err()
    );

    // Forced, from standard input, with the password in neither output.
    let chosen = "an operator's chosen passphrase";
    let (code, stdout, stderr) = ace(
        &["rescue", "--force", "--password-stdin"],
        Some(&format!("{chosen}\n")),
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, "created user rescue\n");
    assert!(!stderr.contains(chosen), "the log holds the password");
    service
        .login("rescue", ace_service::Password::new(chosen), None)
        .await
        .expect("the chosen password logs in");

    // Too short, and nothing is made.
    let (code, _, stderr) = ace(&["weak", "--force", "--password-stdin"], Some("short\n"));
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("at least"), "{stderr}");

    // There's no way to put a password on the command line.
    let (code, _, stderr) = ace(&["third", "--password", "on-the-command-line"], None);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(!stderr.contains("created"), "{stderr}");
}

/// The site builds on ace-rs's list (`ace::app()`) and adds to two of its pools, so it holds what ace-rs's
/// does: its cacheable modules, hunt types and their searches, script command types and action
/// handlers, and the site's collector, its one script command type and its hunt type with its search
/// besides.
#[test]
fn the_site_s_list_is_ace_rs_s_with_its_own_added() {
    let (ace_rs, site) = (ace::app(), ace_site_example::app());
    assert_eq!(site.cacheable_modules(), ace_rs.cacheable_modules());
    let mut scripts = ace_rs.hunt_script_names();
    scripts.push(("hunts/scripts/field_values.py", "field_values"));
    assert_eq!(site.hunt_script_names(), scripts);
    let kinds = |app: &ace_app::App| -> Vec<String> {
        app.hunt_types()
            .iter()
            .map(|k| k.name().to_owned())
            .collect()
    };
    let mut theirs = kinds(&ace_rs);
    theirs.push("example_tickets".to_owned());
    assert_eq!(kinds(&site), theirs);
    assert_eq!(
        site.hunt_searches().into_keys().collect::<Vec<_>>(),
        ["example_tickets", "splunk"]
    );
    assert_eq!(
        ace_rs.hunt_searches().into_keys().collect::<Vec<_>>(),
        ["splunk"]
    );
    let handlers = |app: &ace_app::App| -> Vec<String> {
        app.action_catalog()
            .expect("a catalog")
            .iter()
            .map(|spec| spec.pool_entry())
            .collect()
    };
    assert_eq!(handlers(&site), handlers(&ace_rs));
    assert_eq!(site.collector_names(), ["example"]);
    assert!(
        ace_rs.collector_names().is_empty(),
        "ace-rs ships no collector"
    );
    assert_eq!(site.alert_action_names(), ["ticket_open"]);
    assert!(
        ace_rs.alert_action_names().is_empty(),
        "ace-rs ships no alert action"
    );
    assert_eq!(site.modules_without_a_view(), []);
}

/// PLAN.md decision 55: a site's alert action is built from its overlay section at `ace serve`'s
/// start. With no section, or `enabled: false`, it's off; with one, its link for an alert is its
/// `ticket_url`'s, which may be `http://` to this machine; a link elsewhere over `http://`, one that isn't
/// a URL a page may draw, a user name in it, or settings that don't read stop the start with the reason.
#[test]
fn a_site_s_alert_action_is_built_from_its_overlay_section() {
    let site = ace_site_example::app();
    let actions_for = |yaml: &str| {
        site.alert_actions_for(&ace_sdk::Overlay::from_yaml(yaml).expect("the overlay"))
    };
    assert!(actions_for("{}").expect("builds").is_empty());
    assert!(
        actions_for(
            "alert_actions:\n  ticket_open:\n    enabled: false\n    settings: {ticket_url: javascript:x}\n"
        )
        .expect("off, so not built")
        .is_empty()
    );
    let on = actions_for(
        "alert_actions:\n  ticket_open:\n    settings: {ticket_url: \"http://localhost:9999/\"}\n",
    )
    .expect("builds");
    let origin = json!({});
    let target = ace_gui::AlertActionTarget {
        alert: uuid::Uuid::from_u128(7),
        alert_type: None,
        origin: &origin,
    };
    let links = on.links(&target, |p| p.to_string() == "alert:read");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].label, "Open in Ticket System");
    assert_eq!(
        links[0].href,
        "http://localhost:9999/alerts/00000000-0000-0000-0000-000000000007"
    );
    for (settings, says) in [
        (
            "{ticket_url: \"http://203.0.113.9:9999/\"}",
            "isn't a path on this site",
        ),
        (
            "{ticket_url: \"javascript:alert(1)\"}",
            "isn't a path on this site",
        ),
        (
            "{ticket_url: \"http://me:pw@127.0.0.1/\"}",
            "isn't a path on this site",
        ),
        (
            "{ticket_url: \"https://tickets.example.com/a b\"}",
            "isn't a path on this site",
        ),
        ("{ticket: x}", "its settings"),
    ] {
        let refused = actions_for(&format!(
            "alert_actions:\n  ticket_open:\n    settings: {settings}\n"
        ))
        .expect_err("refused");
        assert!(refused.contains(says), "{settings}: {refused}");
    }
    // a section for an action the binary doesn't add is left, with a warning
    assert!(
        actions_for("alert_actions:\n  nothing_here: {}\n")
            .expect("builds")
            .is_empty()
    );
}

/// A site's module in one mode (`App::module_in_mode`) is eligible in that mode and in no other, and
/// one in a group (`App::module_in_group`) in every mode that runs the group, as ace3 builds a mode
/// from its groups' modules and its `enabled_modules`.
#[test]
fn a_site_s_module_in_a_mode_is_eligible_there_alone() {
    use ace_core::eligibility::{Facts, Ineligible, check};
    let modes = ace_site_example::app().modes();
    let eligible_in = |manifest: ace_sdk::Manifest, kind: ace_results::ObservableKind| {
        let component = ace_sdk::Component::of(manifest);
        let facts = Facts {
            kind,
            directives: &[],
            exclude_modules: &[],
            limit_modules: &[],
        };
        let mut eligible = Vec::new();
        for mode in modes.mode_names() {
            match check(
                &component,
                facts,
                &modes.modules_in(mode),
                &Default::default(),
            ) {
                Ok(()) => eligible.push(mode.to_owned()),
                Err(Ineligible::NotInMode) => {}
                Err(other) => panic!("{} in {mode}: {other:?}", component.key),
            }
        }
        eligible
    };
    assert_eq!(
        eligible_in(
            ace_sdk::Manifest::parser::<ace_site_example::TicketFile>(),
            ace_results::ObservableKind::File
        ),
        ["correlation"]
    );
    assert_eq!(
        eligible_in(
            ace_sdk::Manifest::lookup::<ace_site_example::TicketLookup>(),
            ace_results::ObservableKind::Fqdn
        ),
        ["analysis", "cli", "correlation"]
    );
}

/// PLAN.md 6.1: `ace collect example` runs the site's collector as a process of the site's binary. It
/// reads its own section and its one secret, submits each ticket file once as `collector:example`, which
/// holds `alert:create` through the class `collector`, with its `tags` as the root's own (decision 54),
/// asks before it reads a file that comes back whether its name made a root, and deletes it unread
/// (`Submitter::submitted`, decision 54), skips Finder's `.DS_Store`, logs a metrics event for each
/// submission, and stops on SIGTERM with exit code 0.
#[tokio::test]
async fn a_site_s_collector_submits_each_item_once_and_stops() {
    let test_db = TestDb::new().await;
    let db = test_db.db().pool().clone();
    let dir = tempfile::tempdir().expect("a directory");
    let source = dir.path().join("source");
    std::fs::create_dir(&source).expect("the source");
    std::fs::write(source.join("a.ticket"), "TICKET-1\n").expect("written");
    std::fs::write(source.join("b.ticket"), "TICKET-2\n").expect("written");
    std::fs::write(source.join(".DS_Store"), "finder").expect("written");
    let overlay = dir.path().join("overlay.yaml");
    std::fs::write(
        &overlay,
        format!(
            "collectors:\n  example:\n    poll_seconds: 1\n    settings:\n      directory: {}\n\
             \x20     tags: [tickets, \"<b>vip</b>\"]\n\
             secrets:\n  example_collector_token: env:EXAMPLE_COLLECTOR_TOKEN\n  \
             other_token: env:OTHER_TOKEN\n",
            source.display()
        ),
    )
    .expect("the overlay");
    let mut collect = Command::new(env!("CARGO_BIN_EXE_example-ace"));
    collect
        .args(["collect", "example"])
        .env("ACE_RS_DATABASE_URL", database_url(test_db.name()))
        .env("ACE_RS_OVERLAY", &overlay)
        .env("EXAMPLE_COLLECTOR_TOKEN", "a-source-credential")
        .env("OTHER_TOKEN", "another-process-credential")
        .env("ACE_RS_LOG", "info")
        .env_remove("ACE_RS_OTLP_ENDPOINT");
    let mut process = Process::start(collect, &dir.path().join("collect.log"));
    let roots = || {
        let db = db.clone();
        async move {
            sqlx::query_as::<_, (String, Value, Value, Vec<String>)>(
                "SELECT description, submitted_by::jsonb, origin, tags FROM analysis.roots
                 ORDER BY description",
            )
            .fetch_all(&db)
            .await
            .expect("the roots")
        }
    };
    wait_for("both files submitted", Duration::from_secs(60), || {
        let roots = roots();
        let source = source.clone();
        async move {
            (roots.await.len() == 2
                && !source.join("a.ticket").exists()
                && !source.join("b.ticket").exists())
            .then_some(())
        }
    })
    .await;
    // the source offers a.ticket again
    std::fs::write(source.join("a.ticket"), "TICKET-1\n").expect("written");
    wait_for(
        "the redelivered file taken",
        Duration::from_secs(60),
        || {
            let source = source.clone();
            async move { (!source.join("a.ticket").exists()).then_some(()) }
        },
    )
    .await;
    let log = process.stop();
    let status = process.child.try_wait().expect("waited");
    assert!(status.is_some_and(|s| s.success()), "{status:?}\n{log}");
    // without the terminal's colours
    let mut plain = String::with_capacity(log.len());
    let mut rest = log.as_str();
    while let Some(at) = rest.find('\u{1b}') {
        plain.push_str(&rest[..at]);
        rest = rest[at..].split_once('m').map_or("", |(_, after)| after);
    }
    plain.push_str(rest);
    let log = plain;

    let by = json!({"kind": "internal", "id": "collector:example"});
    let origin = |name: &str| {
        (
            format!("Example ticket file {name}"),
            by.clone(),
            json!({
                "alert_type": "example - ticket",
                "tool": "example collector",
                "details": {"ticket_queue": "triage"},
            }),
            vec!["tickets".to_owned(), "<b>vip</b>".to_owned()],
        )
    };
    assert_eq!(
        roots().await,
        [origin("a.ticket"), origin("b.ticket")],
        "{log}"
    );
    assert!(
        source.join(".DS_Store").exists(),
        "a dot file isn't an item"
    );
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM collection.submitted_keys")
        .fetch_one(&db)
        .await
        .expect("counted");
    assert_eq!(keys, 2);
    let metrics: Vec<&str> = log
        .lines()
        .filter_map(|line| {
            line.split_once("METRICS (collector): ")
                .map(|(_, json)| json)
        })
        .collect();
    let outcomes: Vec<String> = metrics
        .iter()
        .map(|json| {
            // the line's fields follow the event's JSON
            serde_json::Deserializer::from_str(json)
                .into_iter::<Value>()
                .next()
                .expect("an event")
                .expect("JSON")["outcome"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    assert_eq!(
        outcomes,
        ["submitted", "submitted"],
        "the file that came back wasn't submitted again: {log}"
    );
    assert!(log.contains("already submitted; not read again"), "{log}");
    assert!(
        log.contains(r#"secrets=["example_collector_token"]"#),
        "it resolves its own secret and no other: {log}"
    );
    assert!(!log.contains("a-source-credential"), "{log}");
    assert!(!log.contains("another-process-credential"), "{log}");
    assert!(log.contains("collection ended"), "{log}");
}

/// PLAN.md decision 58: `ace export example_file` runs the site's detection export as a process of the
/// site's binary. It refuses to start unless its section turns it on; with `--once` it writes the
/// detections of its types, a subtype under the type it extends, and exits 0; a second pass with nothing
/// changed writes nothing; `--force` writes again; a pass that fails exits 1 and records nothing. It
/// resolves its own secret and no other, and logs a metrics event per pass.
#[tokio::test]
async fn a_site_s_detection_export_publishes_what_changed() {
    let test_db = TestDb::new().await;
    let db = test_db.db().pool().clone();
    let dir = tempfile::tempdir().expect("a directory");
    let target = dir.path().join("detections.csv");
    for (kind, value) in [
        ("email_from", "bad@example.com"),
        ("fqdn", "evil.example.net"),
        ("ipv4", "10.0.0.1"),
    ] {
        sqlx::query(
            "INSERT INTO lists.entries (list, match, value, ignore_case, observable_type, created_by, \
             updated_by) VALUES ('observable_detection', 'exact', $1, false, $2, $3, $3)",
        )
        .bind(value)
        .bind(kind)
        .bind(json!({"kind": "internal", "id": "test"}))
        .execute(&db)
        .await
        .expect("a detection");
    }
    let section = |enabled: &str, path: &Path| {
        format!(
            "exports:\n  example_file:\n{enabled}    settings:\n      path: {}\n\
             \x20     export_list: [email_address, fqdn]\n\
             secrets:\n  example_export_token: env:EXAMPLE_EXPORT_TOKEN\n  \
             other_token: env:OTHER_TOKEN\n",
            path.display()
        )
    };
    let overlay = dir.path().join("overlay.yaml");
    let export = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_example-ace"))
            .arg("export")
            .args(args)
            .env("ACE_RS_DATABASE_URL", database_url(test_db.name()))
            .env("ACE_RS_OVERLAY", &overlay)
            .env("EXAMPLE_EXPORT_TOKEN", "a-target-credential")
            .env("OTHER_TOKEN", "another-process-credential")
            .env("ACE_RS_LOG", "info")
            .env_remove("ACE_RS_OTLP_ENDPOINT")
            .output()
            .expect("ace runs");
        // without the terminal's colours
        let log = String::from_utf8_lossy(&output.stderr).into_owned();
        let mut plain = String::with_capacity(log.len());
        let mut rest = log.as_str();
        while let Some(at) = rest.find('\u{1b}') {
            plain.push_str(&rest[..at]);
            rest = rest[at..].split_once('m').map_or("", |(_, after)| after);
        }
        plain.push_str(rest);
        (output.status, plain)
    };
    let outcome = |log: &str| -> Vec<String> {
        log.lines()
            .filter_map(|line| line.split_once("METRICS (export): ").map(|(_, json)| json))
            .map(|json| {
                serde_json::Deserializer::from_str(json)
                    .into_iter::<Value>()
                    .next()
                    .expect("an event")
                    .expect("JSON")["outcome"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    };

    // off until its section says so
    std::fs::write(&overlay, section("", &target)).expect("the overlay");
    let (status, log) = export(&["example_file", "--once"]);
    assert!(!status.success(), "{log}");
    assert!(
        log.contains("the detection export example_file is off"),
        "{log}"
    );
    let (status, log) = export(&["nothing", "--once"]);
    assert!(!status.success());
    assert!(
        log.contains("this binary has no detection export \"nothing\""),
        "{log}"
    );

    std::fs::write(&overlay, section("    enabled: true\n", &target)).expect("the overlay");
    let (status, log) = export(&["example_file", "--once"]);
    assert!(status.success(), "{log}");
    assert_eq!(outcome(&log), ["published"], "{log}");
    let written = std::fs::read_to_string(&target).expect("the file");
    let lines: Vec<&str> = written.lines().collect();
    assert_eq!(lines.len(), 2, "{written}");
    assert!(lines[0].starts_with("email_address,") && lines[0].ends_with(",bad@example.com"));
    assert!(lines[1].starts_with("fqdn,") && lines[1].ends_with(",evil.example.net"));
    assert!(
        log.contains(r#"secrets=["example_export_token"]"#),
        "it resolves its own secret and no other: {log}"
    );
    assert!(!log.contains("a-target-credential"), "{log}");
    assert!(!log.contains("another-process-credential"), "{log}");

    std::fs::remove_file(&target).expect("removed");
    let (status, log) = export(&["example_file", "--once"]);
    assert!(status.success(), "{log}");
    assert_eq!(outcome(&log), ["unchanged"], "{log}");
    assert!(!target.exists(), "nothing changed, so nothing was written");
    let (status, log) = export(&["example_file", "--once", "--force"]);
    assert!(status.success(), "{log}");
    assert_eq!(outcome(&log), ["published"], "{log}");
    assert_eq!(std::fs::read_to_string(&target).expect("the file"), written);
    let (status, log) = export(&["example_file", "--force"]);
    assert!(!status.success());
    assert!(log.contains("--force publishes once"), "{log}");

    // a path it can't write: the pass fails, exits 1, and keeps the fingerprint it had
    let before: Option<String> =
        sqlx::query_scalar("SELECT fingerprint FROM export.targets WHERE name = 'example_file'")
            .fetch_one(&db)
            .await
            .expect("its record");
    std::fs::write(
        &overlay,
        section(
            "    enabled: true\n",
            &dir.path().join("missing/detections.csv"),
        ),
    )
    .expect("the overlay");
    let (status, log) = export(&["example_file", "--once"]);
    assert_eq!(status.code(), Some(1), "{log}");
    assert_eq!(outcome(&log), ["failed"], "{log}");
    let (after, lease): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT fingerprint, lease_owner FROM export.targets WHERE name = 'example_file'",
    )
    .fetch_one(&db)
    .await
    .expect("its record");
    assert_eq!(after, before);
    assert_eq!(lease, None, "the pass let its lease go");
}

/// `ace schema check` (PLAN.md 4.2) says what the core would, for an author with no pool running.
#[test]
fn the_site_binary_checks_a_result_against_its_types_schema() {
    let dir = tempfile::tempdir().expect("a directory");
    let check = |name: &str, result: &Value| {
        let path = dir.path().join(name);
        std::fs::write(&path, result.to_string()).expect("writes the result");
        let output = Command::new(env!("CARGO_BIN_EXE_example-ace"))
            .args(["schema", "check"])
            .arg(&path)
            .output()
            .expect("ace runs");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        (output.status.code(), stdout)
    };
    let (code, stdout) = check(
        "wrong.json",
        &json!({
            "analysis_type": "rdap_analysis",
            "schema_version": 1,
            "details": {"not_a_field": 1},
            "summary": 3,
        }),
    );
    assert_eq!(code, Some(1), "{stdout}");
    assert!(
        stdout.contains("/details/not_a_field: unknown field"),
        "{stdout}"
    );
    assert!(stdout.contains("/summary: "), "{stdout}");
    let (code, stdout) = check(
        "right.json",
        &json!({
            "analysis_type": "example_ticket_analysis",
            "schema_version": 1,
            "details": {"tickets": ["T-1"]},
        }),
    );
    assert_eq!(code, Some(0), "{stdout}");
    let (code, stdout) = check(
        "unknown.json",
        &json!({"analysis_type": "no_such_type", "schema_version": 1, "details": {}}),
    );
    assert_eq!(code, Some(1), "{stdout}");
    assert!(
        stdout.contains("unknown analysis type no_such_type"),
        "{stdout}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_site_module_adds_an_observable_of_the_sites_type() {
    let test_db = TestDb::new().await;
    let db = test_db.db().pool().clone();
    let dir = tempfile::tempdir().expect("a directory");
    let port = free_port();
    let api = format!("http://127.0.0.1:{port}");
    let web_port = free_port();
    let web = format!("http://127.0.0.1:{web_port}");
    let made = Command::new(env!("CARGO_BIN_EXE_example-ace"))
        .args([
            "user",
            "create-key",
            "site-test",
            "--grant",
            "alert:create",
            "--grant",
            "observable:read",
        ])
        .env("ACE_RS_DATABASE_URL", database_url(test_db.name()))
        .output()
        .expect("runs");
    let stdout = String::from_utf8_lossy(&made.stdout);
    assert!(
        made.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let token = stdout
        .lines()
        .find_map(|line| line.strip_prefix("token (shown once): "))
        .expect("the token")
        .to_owned();

    let overlay = dir.path().join("overlay.yaml");
    std::fs::write(
        &overlay,
        "gui:\n  workspaces:\n    default: missing-default\n    enabled: [missing-extra, missing-extra]\n",
    )
    .expect("writes the overlay");
    let mut serve = Command::new(env!("CARGO_BIN_EXE_example-ace"));
    serve
        .arg("serve")
        .env("ACE_RS_DATABASE_URL", database_url(test_db.name()))
        .env("ACE_RS_API_LISTEN", format!("127.0.0.1:{port}"))
        .env("ACE_RS_CACHE_DIR", dir.path().join("cache"))
        .env("ACE_RS_POOL_TOKEN_LOOKUPS", POOL_TOKEN)
        .env("ACE_RS_WEB_LISTEN", format!("127.0.0.1:{web_port}"))
        .env("ACE_RS_LOG", "info")
        // the site's own pool list, and nothing else of the dev container's
        .env_remove("ACE_RS_POOLS")
        .env("ACE_RS_OVERLAY", overlay)
        .env_remove("ACE_RS_SIGNATURES_REPO")
        .env_remove("ACE_RS_OTLP_ENDPOINT");
    let mut core = Process::start(serve, &dir.path().join("ace.log"));
    let http = reqwest::Client::new();
    wait_for("the site's ace serves", Duration::from_secs(60), || {
        let request = http.get(format!("{api}/healthz")).send();
        async move { request.await.ok().filter(|r| r.status().is_success()) }
    })
    .await;

    // The JSON API lists the site's type beside the open-source ones (PLAN.md 5.6's observable_types).
    let types: Value = http
        .get(format!("{web}/api/observables/v1/types"))
        .bearer_auth(&token)
        .send()
        .await
        .expect("answered")
        .error_for_status()
        .expect("listed")
        .json()
        .await
        .expect("JSON");
    let types = types["types"].as_array().expect("types");
    let ticket = types
        .iter()
        .find(|t| t["name"] == "example_ticket")
        .expect("the site's type is listed");
    assert_eq!(
        *ticket,
        json!({
            "name": "example_ticket",
            "parent": null,
            "deprecated": false,
            "default_display_type": "Ticket",
            "description": "a ticket in the example site's ticket system",
        })
    );
    assert!(types.iter().any(|t| t["name"] == "fqdn"));

    let mut lookups = Command::new(env!("CARGO_BIN_EXE_example-lookups"));
    lookups
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("ACE_RS_API_URL", &api)
        .env("ACE_RS_POOL_TOKEN", POOL_TOKEN)
        .env("ACE_RS_HEALTH_FILE", dir.path().join("health"))
        .env("ACE_RS_LOG", "info");
    let mut pool = Process::start(lookups, &dir.path().join("lookups.log"));

    // RDAP and DNS would look example.com up on the internet, so the submission leaves them out,
    // and the newly registered domains module, which would read the core's empty list, the IDNA
    // module, a parser this test has no pool for, and the two that read what analysts flagged and
    // tagged, which would find nothing
    let analysis = json!({
        "description": "a site's own module and type",
        "analysis_mode": "analysis",
        "observables": [
            {"type": "fqdn", "value": "example.com",
             "exclude_modules": ["rdap_analyzer", "fqdn_analyzer", "nrd_analyzer", "idna_analyzer",
                                 "observable_detection", "user_defined_tagging"]},
            // a ticket the site's ticket system doesn't know, so the lookup says it failed
            {"type": "example_ticket", "value": "LEGACY-7",
             "exclude_modules": ["observable_detection", "user_defined_tagging"]},
        ],
    });
    let body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"analysis\"\r\n\r\n{analysis}\r\n--{BOUNDARY}--\r\n"
    );
    let response = http
        .post(format!("{web}/api/analysis/v1/submit"))
        .bearer_auth(&token)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={BOUNDARY}"),
        )
        .body(body)
        .send()
        .await
        .expect("the submission is answered");
    assert_eq!(response.status(), 201, "{:?}", response.text().await);
    let submitted: Value = response.json().await.expect("JSON");
    let root: Uuid = submitted["id"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .expect("the root's uuid");
    assert_eq!(
        submitted["queued"].as_array().map(Vec::len),
        Some(2),
        "the ticket lookup on the fqdn and on the ticket: {submitted}"
    );

    wait_for("the root completes", Duration::from_secs(60), || {
        let db = db.clone();
        async move {
            let done: Option<bool> = sqlx::query_scalar(
                "SELECT pass > 0 AND completed_pass = pass FROM analysis.roots WHERE id = $1",
            )
            .bind(root)
            .fetch_optional(&db)
            .await
            .expect("reads the root");
            done.filter(|done| *done)
        }
    })
    .await;
    let pool_log = pool.stop();
    let core_log = core.stop();
    for id in ["missing-default", "missing-extra"] {
        let warnings = core_log
            .lines()
            .filter(|line| line.contains("WARN") && line.contains(id))
            .count();
        assert_eq!(warnings, 1, "expected one workspace warning for {id}");
    }

    let tasks: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT t.module, o.type, o.value, t.state::text FROM queue.tasks t
         JOIN analysis.observables o ON o.id = t.observable_id
         WHERE t.root_id = $1 ORDER BY t.id",
    )
    .bind(root)
    .fetch_all(&db)
    .await
    .expect("lists tasks");
    let expected = |kind: &str, value: &str| {
        (
            "example_ticket_lookup".to_owned(),
            kind.to_owned(),
            value.to_owned(),
            "done".to_owned(),
        )
    };
    // the lookup that failed ran to its end too: its task is done, not failed
    assert_eq!(
        tasks,
        [
            expected("fqdn", "example.com"),
            expected("example_ticket", "LEGACY-7"),
            expected("example_ticket", "TICKET-example.com"),
        ],
        "pool:\n{pool_log}\ncore:\n{core_log}"
    );

    // a site's module marks its result failed as any module does (`ResultEnvelope::with_error`),
    // and the core stores the reason beside the result
    let failed: Vec<(String, Option<String>, Value)> = sqlx::query_as(
        "SELECT o.value, r.error, r.details FROM analysis.results r
         JOIN analysis.observables o ON o.id = r.observable_id
         WHERE r.root_id = $1 AND r.error IS NOT NULL",
    )
    .bind(root)
    .fetch_all(&db)
    .await
    .expect("lists the failed results");
    assert_eq!(
        failed,
        [(
            "LEGACY-7".to_owned(),
            Some(
                "the ticket system has no ticket LEGACY-7: its tickets start with TICKET-"
                    .to_owned()
            ),
            json!({"tickets": []}),
        )]
    );

    let results: Vec<(String, String, String, Value)> = sqlx::query_as(
        "SELECT o.type, o.value, r.analysis_type, r.details FROM analysis.results r
         JOIN analysis.observables o ON o.id = r.observable_id
         WHERE r.root_id = $1 AND r.error IS NULL ORDER BY r.id",
    )
    .bind(root)
    .fetch_all(&db)
    .await
    .expect("lists results");
    assert_eq!(
        results,
        [
            (
                "fqdn".to_owned(),
                "example.com".to_owned(),
                "example_ticket_analysis".to_owned(),
                json!({"tickets": ["TICKET-example.com"]}),
            ),
            (
                "example_ticket".to_owned(),
                "TICKET-example.com".to_owned(),
                "example_ticket_analysis".to_owned(),
                json!({"tickets": ["TICKET-example.com"]}),
            ),
        ]
    );
    assert!(
        pool_log.contains("contained"),
        "the site's pool ran contained:\n{pool_log}"
    );
}

/// PLAN.md 7.10 batch 3, ace3's test_child.py `test_the_sandboxed_scan_cannot_read_saq_home`: a validation's
/// scan, `ace yara replay --contained` as `ace serve` runs it, reads only its validation's directory. ace3's
/// case shows it with a rule file that includes a file outside. Here no include leaves its signature
/// directory, contained or not (`ace_yara::include`), so that file is left out both times with the
/// include's error and the outside file is never compiled in; what shows the containment is a unit whose
/// file is outside the validation, which the contained replay can't open and the same replay uncontained
/// scans. Through a site's binary, so the command comes with `ace-app`.
#[test]
fn a_contained_replay_reads_only_its_validation() {
    let work = tempfile::Builder::new()
        .prefix("svswork")
        .tempdir_in("/tmp")
        .expect("a directory");
    let outside = tempfile::tempdir().expect("a directory");
    let secret = outside.path().join("secret.yar");
    std::fs::write(&secret, "rule secret { condition: true }\n").expect("writes");
    let namespace = work.path().join("base/tree/yara/acme");
    std::fs::create_dir_all(&namespace).expect("makes it");
    let steal = namespace.join("steal.yar");
    std::fs::write(
        &steal,
        format!(
            "include \"{}\"\nrule x {{ strings: $a = \"evil\" condition: $a }}\n",
            secret.display()
        ),
    )
    .expect("writes");
    let plain = namespace.join("plain.yar");
    std::fs::write(
        &plain,
        "rule plain { strings: $a = \"evil\" condition: $a }\n",
    )
    .expect("writes");
    let unit = work.path().join("u/0/files/x.bin");
    std::fs::create_dir_all(unit.parent().unwrap()).expect("makes it");
    std::fs::write(&unit, "some evil text\n").expect("writes");
    let outside_unit = outside.path().join("x.bin");
    std::fs::write(&outside_unit, "more evil text outside\n").expect("writes");
    let side = work.path().join("base");
    let job = json!({
        "version": 1,
        "tree_root": work.path().join("base/tree"),
        "file_timeout": 10,
        "namespaces": [{"name": "acme", "directory": namespace, "files": [plain, steal]}],
        "units": [
            {"id": 0, "path": unit, "meta_tags": []},
            {"id": 1, "path": outside_unit, "meta_tags": []},
        ],
    });
    std::fs::write(side.join("job.json"), job.to_string()).expect("writes the job");
    let replay = |contained: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_example-ace"));
        command.args(["yara", "replay"]);
        if contained {
            command
                .args(["--contained", "--read"])
                .arg(work.path())
                .args(["--cpu-seconds", "60", "--memory-mb", "4096"]);
        }
        let output = command
            .arg(&side)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .expect("ace runs");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value =
            serde_json::from_slice(&std::fs::read(side.join("result.json")).expect("a result"))
                .expect("JSON");
        let stolen = result["files"]
            .as_array()
            .expect("files")
            .iter()
            .find(|f| f["path"].as_str().unwrap().ends_with("steal.yar"))
            .expect("the stealing file")["error"]
            .clone();
        let mut matched: Vec<String> = result["units"]["0"]["matches"]
            .as_array()
            .expect("matches")
            .iter()
            .map(|m| m["rule"].as_str().unwrap().to_owned())
            .collect();
        matched.sort();
        let outside = &result["units"]["1"];
        let outside = (
            outside["matches"].as_array().expect("matches").len(),
            outside["errors"].as_array().expect("errors").len(),
        );
        (stolen, matched, outside)
    };

    let (error, matched, outside_unit) = replay(true);
    let error = error.as_str().expect("left out");
    assert!(
        error.contains("include") && error.contains("secret.yar") && error.contains("absolute"),
        "{error}"
    );
    assert_eq!(matched, ["plain"]);
    assert_eq!(outside_unit, (0, 1), "the file outside can't be opened");

    // uncontained, the include is refused the same, and the file outside is scanned
    let (again, matched, outside_unit) = replay(false);
    assert_eq!(again.as_str(), Some(error));
    assert_eq!(matched, ["plain"]);
    assert_eq!(outside_unit, (1, 0));
}
