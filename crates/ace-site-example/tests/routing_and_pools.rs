use crate::common::*;

/// An alert as a router reads it, with these tags.
fn routed_alert(tags: &[&str]) -> ace_service::routing::Alert {
    ace_service::routing::Alert {
        root: Uuid::new_v4(),
        description: "an alert".to_owned(),
        pass: 1,
        queue: ace_service::DEFAULT_QUEUE.to_owned(),
        disposition: None,
        alerted_at: chrono::Utc::now(),
        detections: Vec::new(),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        last_change: None,
    }
}

/// PLAN.md 7.13, ace3's `test_the_shipped_configuration_loads`: with no overlay, the open-source binary routes
/// with SVS's marker router (7.10 batch 7a) ahead of the built-in one, as ace3's `saq.default.yaml` does.
#[test]
fn the_shipped_routers_are_the_marker_router_and_the_built_in_one() {
    let routers = ace::app()
        .alert_routers(&ace_sdk::Overlay::default())
        .expect("loads");
    assert_eq!(
        routers.names(),
        [("svs_marker", 100), ("detection_queue", 500)]
    );
}

/// PLAN.md 7.10 batch 8: every binary runs SVS's marker router, not only the open-source one. A binary
/// built from `App::new()` with nothing added has it, so a test run's alerts never stay in the queue
/// analysts triage for want of a line in a site's list; and its name is taken, so a router the binary
/// adds, or one its overlay configures, can't be called `svs_marker`.
#[test]
fn a_binary_built_from_app_new_runs_the_marker_router() {
    let bare = ace_app::App::new()
        .alert_routers(&ace_sdk::Overlay::default())
        .expect("loads");
    assert_eq!(
        bare.names(),
        [("svs_marker", 100), ("detection_queue", 500)]
    );

    let router = || -> std::sync::Arc<dyn ace_service::routing::Router> {
        std::sync::Arc::new(
            ace_site_example::ExampleTagRouter::new(&json!({"tag": "t", "queue": "q"}))
                .expect("builds"),
        )
    };
    let error = ace_app::App::new()
        .alert_router("svs_marker", 50, router())
        .alert_routers(&ace_sdk::Overlay::default())
        .expect_err("the name is the marker router's");
    assert_eq!(
        error,
        "an alert router named \"svs_marker\" is there already"
    );
    // the built-in one's name is refused too, as before
    let error = ace_app::App::new()
        .alert_router("detection_queue", 50, router())
        .alert_routers(&ace_sdk::Overlay::default())
        .expect_err("the name is a built-in's");
    assert_eq!(
        error,
        "\"detection_queue\" is the name of a built-in router"
    );
    // and an overlay's entry can't take it either
    let overlay = ace_sdk::Overlay::from_yaml(
        "alert_routers:\n  svs_marker:\n    type: example_tag\n    priority: 50\n    settings:\n      \
         tag: t\n      queue: q\n",
    )
    .expect("parses");
    let error = ace_site_example::app()
        .alert_routers(&overlay)
        .expect_err("the name is the marker router's");
    assert_eq!(
        error,
        "alert_routers.svs_marker: an alert router named \"svs_marker\" is there already"
    );
    // a site's own router runs beside it
    let beside = ace_app::App::new()
        .alert_router("site_first", 50, router())
        .alert_routers(&ace_sdk::Overlay::default())
        .expect("loads");
    assert_eq!(
        beside.names(),
        [
            ("site_first", 50),
            ("svs_marker", 100),
            ("detection_queue", 500)
        ]
    );
}

/// PLAN.md 7.13, ace3's `TestExampleIntegration`: the example router is loaded the way an overlay entry
/// loads it, routes an alert with its tag, and does nothing to one without; settings it doesn't know stop
/// startup.
#[tokio::test]
async fn the_example_router_loads_and_routes_only_tagged_alerts() {
    let entry = |extra: &str| {
        format!(
            "alert_routers:\n  example_tag_router:\n    type: example_tag\n    priority: 400\n    settings:\n      tag: example_route\n      queue: example\n{extra}"
        )
    };
    let overlay = ace_sdk::Overlay::from_yaml(&entry("")).expect("parses");
    let routers = ace_site_example::app()
        .alert_routers(&overlay)
        .expect("loads");
    assert_eq!(
        routers.names(),
        [
            ("svs_marker", 100),
            ("example_tag_router", 400),
            ("detection_queue", 500)
        ]
    );
    let test_db = TestDb::new().await;
    let mut tx = test_db.db().begin().await.expect("begins");
    let stage = ace_service::routing::Stage::Alerted;
    assert_eq!(
        routers
            .decide(&routed_alert(&[]), stage, &mut tx)
            .await
            .expect("decides"),
        None
    );
    let decision = routers
        .decide(&routed_alert(&["example_route"]), stage, &mut tx)
        .await
        .expect("decides")
        .expect("a decision");
    assert_eq!(
        (decision.queue.as_str(), decision.router.as_str()),
        ("example", "example_tag_router")
    );
    let typo = ace_sdk::Overlay::from_yaml(&entry("      colour: red\n")).expect("parses");
    let error = ace_site_example::app()
        .alert_routers(&typo)
        .expect_err("refused");
    assert!(
        error.contains("example_tag_router") && error.contains("colour"),
        "{error}"
    );
}

/// The site's parser pool binary with `overlay` as its site overlay, run as the pool's supervisor
/// with no lease API to reach: its exit code and what it wrote on stderr.
fn parser_pool_start(overlay: &str) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().expect("a directory");
    let overlay_at = dir.path().join("overlay.yaml");
    std::fs::write(&overlay_at, overlay).expect("writes the overlay");
    let output = Command::new(env!("CARGO_BIN_EXE_example-parsers"))
        .env_clear()
        .env("ACE_RS_OVERLAY", &overlay_at)
        .env("ACE_RS_RULESET_DIR", dir.path().join("rulesets"))
        .output()
        .expect("the pool runs");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// PLAN.md 2.23, for a site's parser pool: the pool checks its overlay and builds every module
/// when it starts, so a bad setting for any module, the site's own or an open-source one, stops
/// it then with the module's name. A task process builds only its task's module from the block
/// that passed here, so this is the one place the check happens. The pool is run with no lease
/// API: a refused overlay ends it before it looks for one, and an overlay it takes ends it there.
#[test]
fn a_site_s_parser_pool_refuses_a_bad_setting_when_it_starts() {
    let refused = [
        // a key the site's module hasn't (ace3 #858)
        (
            "modules:\n  example_ticket_file:\n    settings:\n      prefx: CASE-\n",
            "setup failed: the overlay's modules.example_ticket_file.settings: unknown settings key prefx",
        ),
        // a value of the wrong type
        (
            "modules:\n  example_ticket_file:\n    settings:\n      prefix: [CASE-]\n",
            "setup failed: the overlay's modules.example_ticket_file.settings: invalid setting prefix",
        ),
        // the site's module's init refuses its settings
        (
            "modules:\n  example_ticket_file:\n    settings:\n      prefix: ''\n",
            "setup failed: module example_ticket_file: prefix must not be empty",
        ),
        // and so does an instance of it
        (
            "modules:\n  example_ticket_file:\n    instances:\n      case_tickets:\n        settings:\n          prefix: ''\n",
            "setup failed: module example_ticket_file: prefix must not be empty",
        ),
        // an open-source module's key
        (
            "modules:\n  email_analyzer:\n    settings:\n      no_such_key: 1\n",
            "setup failed: the overlay's modules.email_analyzer.settings: unknown settings key no_such_key",
        ),
        // an open-source module's init: a network that isn't one
        (
            "modules:\n  network_identifier:\n    settings:\n      networks:\n        - cidr: nonsense\n          name: office\n",
            "setup failed: module network_identifier: network \"nonsense\" isn't a range",
        ),
        // a module that is off by default, turned on without what it needs
        (
            "modules:\n  ssdeep: {}\n",
            "setup failed: module ssdeep: ssdeep needs ssdeep_hashes",
        ),
        // an instance of a module with a name the overlay may not give it
        (
            "modules:\n  example_ticket_file:\n    instances:\n      email_analyzer: {}\n",
            "setup failed: the overlay's instance email_analyzer of example_ticket_file has a module's or another instance's name",
        ),
        // a key the overlay itself hasn't
        ("module: {}\n", "setup failed: the overlay doesn't parse"),
    ];
    for (overlay, error) in refused {
        let (code, stderr) = parser_pool_start(overlay);
        assert_eq!(code, Some(2), "{overlay}\n{stderr}");
        assert!(stderr.contains(error), "{overlay}\n{stderr}");
    }
    // what the pool takes: no overlay sections, a site module's settings and an instance of it,
    // a section for a module the binary no longer has (#901, #916) and another pool's module's
    let taken = [
        "",
        "modules:\n  example_ticket_file:\n    instances:\n      case_tickets:\n        settings:\n          prefix: CASE-\n      ticket_tickets: {}\n",
        "modules:\n  a_module_removed_last_year:\n    settings:\n      anything: 1\n  example_ticket_lookup:\n    settings:\n      no_such_key: 1\n",
    ];
    for overlay in taken {
        let (code, stderr) = parser_pool_start(overlay);
        assert!(!stderr.contains("setup failed"), "{overlay}\n{stderr}");
        // it got as far as the lease API it wasn't given
        assert_eq!(code, Some(2), "{overlay}\n{stderr}");
        assert!(stderr.contains("ACE_RS_API_URL"), "{overlay}\n{stderr}");
    }
}

/// A task of the component `key`, made of `module`, on a file holding `bytes`: the request a
/// parser pool's supervisor writes its task process, here written by hand.
fn task_request(
    dir: &Path,
    module: &str,
    key: &str,
    settings: Option<Value>,
    bytes: &[u8],
) -> ace_pool::supervisor::TaskRequest {
    let (input, outputs) = (dir.join("input"), dir.join("outputs"));
    std::fs::write(&input, bytes).expect("writes the input");
    std::fs::create_dir_all(&outputs).expect("an output directory");
    // the module doesn't check the hash, and nothing downloads the file
    let sha256 = "0".repeat(64);
    let task = serde_json::from_value(json!({
        "id": 1,
        "root": "00000000-0000-0000-0000-000000000000",
        "module": key,
        "attempts": 1,
        "lease_expires_at": "2030-01-01T00:00:00Z",
        "lease_seconds": 30.0,
        "observable": {
            "type": "file",
            "value": sha256,
            "file": {
                "path": "notes.txt",
                "sha256": sha256,
                "size": bytes.len(),
                "facts": {"description": "ASCII text", "mime": "text/plain",
                          "is_ole_file": false, "is_rtf_file": false, "has_pdf_marker": false,
                          "is_pe_file": false, "is_zip_file": false, "is_jar_file": false,
                          "is_x509": false, "is_lnk_file": false, "is_email_file": false,
                          "tests": {"is_pcap_file": false}},
                "download": {"url": "http://unused.invalid/"},
            },
        },
    }))
    .expect("a leased task");
    let manifest = ace_sdk::Manifest::parser::<ace_site_example::TicketFile>();
    ace_pool::supervisor::TaskRequest {
        task,
        module: module.to_owned(),
        settings,
        profile: ace_pool::SandboxProfile::for_manifest(&manifest)
            .allow_read(&input)
            .allow_write(&outputs),
        input: Some(input),
        email_parts: Vec::new(),
        tree_files: None,
        outputs,
        tools: None,
        scan_output: None,
        observable_types: Default::default(),
        containment: ace_pool::ContainmentMode::Full,
    }
}

/// Runs the site's parser pool binary as a task process on `request`, with an empty environment
/// as the supervisor starts it: its exit code, its stdout and its stderr.
fn task_process(request: &ace_pool::supervisor::TaskRequest) -> (Option<i32>, Vec<u8>, String) {
    use std::io::Write;
    let mut child = Command::new(env!("CARGO_BIN_EXE_example-parsers"))
        .arg("task")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the task process starts");
    child
        .stdin
        .take()
        .expect("its stdin")
        .write_all(&serde_json::to_vec(request).expect("the request"))
        .expect("writes the request");
    let output = child.wait_with_output().expect("the task process ends");
    (
        output.status.code(),
        output.stdout,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// A site's parser logs from its task process, in the production binary's `task` mode: its event is a
/// line of JSON on stderr, at its level with its fields, which the supervisor logs again
/// (`ace_pool::task_log`). The process had no subscriber, and the line was dropped. Its environment is
/// empty, as the supervisor's is when it has no `ACE_RS_LOG`, so this is the default filter.
#[test]
fn a_site_s_parser_logs_from_its_task_process() {
    let dir = tempfile::tempdir().expect("a directory");
    let module = "example_ticket_file";
    let mut text = b"TICKET-42 ".to_vec();
    text.resize(1024 * 1024 + 10, b' ');
    let (code, stdout, stderr) =
        task_process(&task_request(dir.path(), module, module, None, &text));
    assert_eq!(code, Some(0), "{stderr}");
    let end: Value = serde_json::from_slice(&stdout).expect("a task's end");
    assert_eq!(
        end["end"]["result"]["details"]["tickets"],
        json!(["TICKET-42"])
    );
    let events: Vec<ace_pool::task_log::TaskLog> = stderr
        .lines()
        .filter_map(ace_pool::task_log::TaskLog::parse)
        .map(|event| event.expect("an event that reads"))
        .collect();
    assert_eq!(events.len(), 1, "{stderr}");
    let event = &events[0];
    assert_eq!(
        (event.level.as_str(), event.target.as_str()),
        ("INFO", "ace_site_example")
    );
    assert!(
        event.message.contains("longer than the parser reads"),
        "{event:?}"
    );
    assert_eq!(
        Value::Object(event.fields.clone()),
        json!({"size": text.len(), "read": 1024 * 1024})
    );
    // the rest of stderr is as it was
    assert!(stderr.contains("contained: Contained"), "{stderr}");
}

/// #26, PLAN.md decision 66: the production binary's task process, which has an empty environment
/// and so no types file, takes the observable types its request carries before it reads the task, so
/// a task on an observable of a type only the site's types file defines runs. An entry it can't
/// merge is left out with an ERROR, and the task runs all the same.
#[test]
fn a_task_process_takes_the_observable_types_its_request_carries() {
    // the binary's types before the file's, as the binary installs them, whichever test runs first
    ace_results::install_types(ace_site_example::OBSERVABLE_TYPES).expect("the site's types");
    let file = "types:\n  zz_site_attachment:\n    extends: file\n";
    let entries = ace_sdk::overlay::parse_types_file(file).expect("parses");
    // this process, which writes the request, has the types as the supervisor has them
    assert!(ace_results::merge_file_types(&entries).refused.is_empty());
    let dir = tempfile::tempdir().expect("a directory");
    let module = "example_ticket_file";
    let mut request = task_request(dir.path(), module, module, None, b"see TICKET-42");
    request.task.observable.kind = "zz_site_attachment".parse().expect("the site's type");
    request.observable_types = entries;
    request.observable_types.insert(
        "zz_site_orphan".to_owned(),
        ace_results::FileType {
            extends: Some("zz_no_such_type".to_owned()),
            ..Default::default()
        },
    );

    let (code, stdout, stderr) = task_process(&request);
    assert_eq!(code, Some(0), "{stderr}");
    let end: Value = serde_json::from_slice(&stdout).expect("a task's end");
    assert_eq!(end["end"]["outcome"], "done", "{end}");
    assert_eq!(
        end["end"]["result"]["details"]["tickets"],
        json!(["TICKET-42"])
    );
    let refused: Vec<ace_pool::task_log::TaskLog> = stderr
        .lines()
        .filter_map(ace_pool::task_log::TaskLog::parse)
        .map(|event| event.expect("an event that reads"))
        .filter(|event| event.level == "ERROR")
        .collect();
    assert_eq!(refused.len(), 1, "{stderr}");
    assert_eq!(refused[0].fields["type"], "zz_site_orphan", "{stderr}");
}

/// A site's parser runs in a task process that builds it alone, from the settings its request
/// carries: the request names the module, and the process is given no overlay and no ruleset
/// directory, so it has nothing to build the pool's other modules from as the pool configured
/// them. It is contained before it reads the file. A module whose `init` fails on the settings it
/// is sent fails the task's setup, with its name, and a module the binary hasn't is refused.
#[test]
fn a_site_s_parser_is_built_alone_in_its_task_process() {
    let dir = tempfile::tempdir().expect("a directory");
    let module = "example_ticket_file";
    let text = b"see TICKET-42 and CASE-9, then TICKET-7 and TICKET-42 again";
    // the task's end as JSON, beside its cost: this process hasn't the site's observable types,
    // which the result's new observables are of
    let end = |stdout: &[u8]| {
        serde_json::from_slice::<Value>(stdout).expect("a task's end")["end"].take()
    };

    // on its defaults, as itself
    let (code, stdout, stderr) =
        task_process(&task_request(dir.path(), module, module, None, text));
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.contains("contained: Contained"), "{stderr}");
    let done = end(&stdout);
    assert_eq!(done["outcome"], "done", "{done}");
    assert_eq!(
        done["result"]["details"]["tickets"],
        json!(["TICKET-42", "TICKET-7"])
    );
    // the result adds each ticket as an observable of the site's type
    assert_eq!(done["result"]["observables"][0]["type"], "example_ticket");

    // as an instance, with the instance's settings
    let settings = Some(json!({"prefix": "CASE-"}));
    let (code, stdout, stderr) = task_process(&task_request(
        dir.path(),
        module,
        "case_tickets",
        settings,
        text,
    ));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        end(&stdout)["result"]["details"]["tickets"],
        json!(["CASE-9"])
    );

    // a file that names no ticket is declined
    let (code, stdout, stderr) = task_process(&task_request(
        dir.path(),
        module,
        module,
        None,
        b"nothing here",
    ));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(end(&stdout)["outcome"], "skipped");

    // what the module declares it takes: the pool checks it before `analyze`, so a file the
    // settings skip is declined though it names tickets, and an empty one is
    let skip = Some(json!({"skip_extensions": [".TXT", ".txt"]}));
    let (code, stdout, stderr) =
        task_process(&task_request(dir.path(), module, module, skip, text));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(end(&stdout)["outcome"], "skipped", "{stderr}");
    let (code, stdout, stderr) = task_process(&task_request(dir.path(), module, module, None, b""));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(end(&stdout)["outcome"], "skipped", "{stderr}");
    // and the core reads the same declaration from the overlay's settings, as data
    let overlay = ace_sdk::Overlay::from_yaml(
        "modules:\n  example_ticket_file:\n    settings:\n      skip_extensions: [.bin]\n",
    )
    .expect("parses");
    let components = overlay
        .components(&[ace_sdk::Manifest::parser::<ace_site_example::TicketFile>()])
        .expect("builds");
    let takes = &components[0].takes;
    assert_eq!(
        takes.describe()[1]["when"],
        json!({"not": {"extension": {"test": {"one_of": [".bin"]}, "case": "lower"}}})
    );
    let facts = |path: &'static str| ace_sdk::takes::Facts {
        kind: ace_results::ObservableKind::File,
        directives: &[],
        directive_sources: &[],
        relationships: &[],
        redirected: false,
        added_by: &[],
        at_root: false,
        mode: None,
        file: Some(ace_sdk::takes::FileFacts {
            path,
            size: Some(10),
            facts: None,
            role: None,
            yara_meta: Some(&[]),
        }),
        results: Box::leak(Box::default()),
        origins: None,
    };
    assert_eq!(
        takes.check(&facts("dir/a.BIN")),
        Err("its extension is one the settings skip")
    );
    assert_eq!(takes.check(&facts("a.bin/notes.txt")), Ok(()));

    // settings its init refuses fail the setup, exit 10, before anything is contained or run
    let settings = Some(json!({"prefix": ""}));
    let (code, stdout, stderr) =
        task_process(&task_request(dir.path(), module, module, settings, text));
    assert_eq!(code, Some(10), "{stderr}");
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("setup failed: module example_ticket_file: prefix must not be empty"),
        "{stderr}"
    );
    assert!(!stderr.contains("contained"), "{stderr}");

    // a module this pool hasn't: the site's lookup is the network pool's
    let (code, _, stderr) = task_process(&task_request(
        dir.path(),
        "example_ticket_lookup",
        "example_ticket_lookup",
        None,
        text,
    ));
    assert_eq!(code, Some(10), "{stderr}");
    assert!(
        stderr.contains("setup failed: this pool doesn't run example_ticket_lookup"),
        "{stderr}"
    );
}

/// The site's overlay with its ticket system named once as a shared connection
/// (`ace_sdk::connections`), bound to the ticket lookup's slot, and a secret no component uses.
const TICKET_CONNECTION: &str = "\
connections:
  tickets:
    type: example_ticket_system
    settings:
      url: https://tickets.site.example
      request_timeout_seconds: 5
    secrets:
      token: ticket_token
modules:
  example_ticket_lookup:
    connections:
      tickets: tickets
secrets:
  ticket_token: env:ACE_RS_TEST_TICKET_TOKEN
  other_token: env:ACE_RS_TEST_OTHER_TOKEN
";

/// A connection's own ports join its pool's (PLAN.md decision 35): the ticket system's proxy, on any
/// port, is one the lookups pool reaches once the overlay binds the connection to the lookup there,
/// and not otherwise.
#[test]
fn a_connection_s_proxy_port_joins_its_pool_s_ports() {
    let app = ace_site_example::app();
    let proxied = TICKET_CONNECTION.replace(
        "      request_timeout_seconds: 5\n",
        "      request_timeout_seconds: 5\n      proxy: http://proxy.site.example:3128\n",
    );
    assert_ne!(proxied, TICKET_CONNECTION);
    let overlay = ace_sdk::Overlay::from_yaml(&proxied).expect("loads");
    assert_eq!(app.check_overlay(&overlay), Ok(()));
    assert_eq!(
        app.lookup_connection_ports("lookups", &overlay),
        Ok(Some(vec![3128]))
    );
    let direct = ace_sdk::Overlay::from_yaml(TICKET_CONNECTION).expect("loads");
    assert_eq!(
        app.lookup_connection_ports("lookups", &direct),
        Ok(Some(vec![]))
    );
    // bound by no component, a connection adds nothing
    let unbound = proxied.replace(
        "  example_ticket_lookup:\n    connections:\n      tickets: tickets\n",
        "  example_ticket_lookup: {}\n",
    );
    assert_ne!(unbound, proxied);
    let overlay = ace_sdk::Overlay::from_yaml(&unbound).expect("loads");
    assert_eq!(
        app.lookup_connection_ports("lookups", &overlay),
        Ok(Some(vec![]))
    );
    assert_eq!(app.lookup_connection_ports("nowhere", &overlay), Ok(None));
}

/// A shared connection: the site's binary checks it against the site's connection type, the ticket
/// lookup gets its settings under its slot's name and its secret by role and no other secret, and a
/// cached result's key holds the connection's identity (its URL) and not its timeout.
#[test]
fn a_site_s_shared_connection_is_named_once_and_bound_by_its_lookup() {
    let app = ace_site_example::app();
    assert_eq!(app.check_overlay(&ace_sdk::Overlay::default()), Ok(()));
    let overlay = ace_sdk::Overlay::from_yaml(TICKET_CONNECTION).expect("loads");
    assert_eq!(app.check_overlay(&overlay), Ok(()));
    assert!(
        app.connection_kinds()
            .iter()
            .any(|kind| kind.name == "example_ticket_system")
    );
    let manifests = [ace_sdk::Manifest::lookup::<ace_site_example::TicketLookup>()];
    let components = overlay.components(&manifests).expect("components");
    let lookup = &components[0];
    assert_eq!(
        lookup.settings,
        Some(
            json!({"tickets": {"url": "https://tickets.site.example", "request_timeout_seconds": 5}})
        )
    );
    assert_eq!(lookup.own_settings(), None);
    let env = |name: &str| match name {
        "ACE_RS_TEST_TICKET_TOKEN" => Some("ticket-value".to_owned()),
        "ACE_RS_TEST_OTHER_TOKEN" => Some("other-value".to_owned()),
        _ => None,
    };
    // the process resolves the connection's secret and not the one nothing names (PLAN.md 2.24)
    let secrets = ace_pool::secrets::resolve_components("lookups", &components, &overlay, &env);
    assert_eq!(secrets.names(), ["ticket_token"]);
    let connections = ace_sdk::Connections::resolve(&lookup.connections, &secrets);
    assert_eq!(
        connections.secret("tickets", "token").map(|s| s.expose()),
        Some("ticket-value")
    );
    let settings = connections
        .settings::<ace_site_example::TicketSystem>("tickets")
        .expect("its settings");
    assert_eq!(settings.request_timeout_seconds, 5);
    // a module built from the component reads them as its own settings' `tickets`
    let built: ace_site_example::TicketSettings =
        ace_sdk::load_settings(lookup.settings.as_ref()).expect("loads");
    assert_eq!(built.tickets.url, "https://tickets.site.example");
    assert_eq!(built.prefix, "TICKET-");

    // an instance takes its module's bindings, and binds a slot of its own over one
    let instances = TICKET_CONNECTION
    .replace(
        "    connections:\n      tickets: tickets\n",
        "    connections:\n      tickets: tickets\n    instances:\n      site_a: {}\n      site_b:\n        connections:\n          tickets: tickets_b\n",
    )
    .replace(
        "modules:\n",
        "  tickets_b:\n    type: example_ticket_system\n    settings: {url: https://b.site.example}\nmodules:\n",
    );
    let overlay = ace_sdk::Overlay::from_yaml(&instances).expect("loads");
    let urls: Vec<(String, String)> = overlay
        .components(&manifests)
        .expect("components")
        .iter()
        .map(|c| {
            (
                c.key.clone(),
                c.settings.as_ref().expect("settings")["tickets"]["url"]
                    .as_str()
                    .expect("a url")
                    .to_owned(),
            )
        })
        .collect();
    assert_eq!(
        urls,
        [
            (
                "site_a".to_owned(),
                "https://tickets.site.example".to_owned()
            ),
            ("site_b".to_owned(), "https://b.site.example".to_owned()),
        ]
    );

    // the cache key: the URL is in it, the timeout isn't, and the module's own settings are
    let mut cached = manifests[0];
    cached.cache = Some(ace_sdk::cache::Cache::new(1, Duration::from_secs(3600)));
    let key = |yaml: &str| {
        let component = ace_sdk::Overlay::from_yaml(yaml)
            .expect("loads")
            .components(&[cached])
            .expect("components")
            .remove(0);
        ace_core::cache::key(&component, "fqdn", "a.example", &Default::default()).expect("a key")
    };
    let base = key(TICKET_CONNECTION);
    assert_eq!(
        base,
        key(&TICKET_CONNECTION.replace("request_timeout_seconds: 5", "request_timeout_seconds: 60")),
        "a timeout doesn't change what is found"
    );
    assert_ne!(
        base,
        key(&TICKET_CONNECTION.replace("tickets.site.example", "other.site.example")),
        "another ticket system may answer otherwise"
    );
    assert_ne!(
        base,
        key(&TICKET_CONNECTION.replace(
            "    connections:\n      tickets: tickets\n",
            "    connections:\n      tickets: tickets\n    settings:\n      prefix: CASE-\n",
        )),
        "the module's own settings are in it"
    );
}

/// What the overlay may not say of a shared connection, each refused with its path: by any process
/// that reads the overlay (a name no connection has, a secret `secrets:` hasn't), by the site's `ace`
/// (a type no component takes), and by whatever binds it (a setting or a role its type hasn't, a slot
/// its component hasn't, the slot's settings written in the module's own block).
#[test]
fn a_shared_connection_the_overlay_can_t_use_is_refused_with_its_path() {
    let app = ace_site_example::app();
    let manifests = [ace_sdk::Manifest::lookup::<ace_site_example::TicketLookup>()];
    let refusal = |yaml: &str| -> String {
        let overlay = match ace_sdk::Overlay::from_yaml(yaml) {
            Ok(overlay) => overlay,
            Err(e) => return e.to_string(),
        };
        if let Err(e) = overlay.components(&manifests) {
            // a pool refuses it when it builds its modules, and the site's `ace` before that
            let checked = app
                .check_overlay(&overlay)
                .expect_err("the binary refuses it too");
            return format!("{e}\n{checked}");
        }
        app.check_overlay(&overlay).expect_err("refused")
    };
    let cases = [
        (
            TICKET_CONNECTION.replace("      tickets: tickets\n", "      tickets: ticket\n"),
            "the overlay's modules.example_ticket_lookup.connections.tickets: \"ticket\" isn't a connection in connections:",
        ),
        (
            TICKET_CONNECTION.replace("token: ticket_token", "token: tiket_token"),
            "the overlay's connections.tickets.secrets.token: \"tiket_token\" isn't a secret in secrets:",
        ),
        (
            TICKET_CONNECTION.replace("type: example_ticket_system", "type: example_tickets"),
            "the overlay's connections.tickets.type: no component of this binary takes a connection of type \"example_tickets\"",
        ),
        (
            TICKET_CONNECTION.replace("request_timeout_seconds: 5", "request_timeout: 5"),
            "the overlay's connections.tickets.settings: unknown settings key request_timeout",
        ),
        (
            TICKET_CONNECTION.replace("token: ticket_token", "password: ticket_token"),
            "the overlay's connections.tickets.secrets.password: a connection of type example_ticket_system has no secret \"password\"",
        ),
        (
            TICKET_CONNECTION.replace("      tickets: tickets\n", "      ticket_system: tickets\n"),
            "the overlay's modules.example_ticket_lookup.connections.ticket_system: this has no slot \"ticket_system\"; its slots are [\"tickets\"]",
        ),
        (
            TICKET_CONNECTION.replace(
                "    connections:\n      tickets: tickets\n",
                "    settings:\n      tickets:\n        url: https://elsewhere.example\n",
            ),
            "the overlay's modules.example_ticket_lookup.settings.tickets: the settings of the slot tickets come from the connection",
        ),
    ];
    for (yaml, error) in cases {
        let refused = refusal(&yaml);
        assert!(refused.contains(error), "{yaml}\n{refused}");
    }
}

/// PLAN.md 2.24 for a shared connection: the site's network pool binary resolves the secret of the
/// connection its lookup binds, and not a secret no component of it names, and its startup log lists
/// only the one; a connection the pool can't use stops it with the path.
#[test]
fn a_site_s_network_pool_holds_only_its_connections_secrets() {
    let start = |overlay: &str| {
        let dir = tempfile::tempdir().expect("a directory");
        let overlay_at = dir.path().join("overlay.yaml");
        std::fs::write(&overlay_at, overlay).expect("writes the overlay");
        let output = Command::new(env!("CARGO_BIN_EXE_example-lookups"))
            .env_clear()
            .env("ACE_RS_OVERLAY", &overlay_at)
            .env("ACE_RS_TEST_TICKET_TOKEN", "ticket-value")
            .env("ACE_RS_TEST_OTHER_TOKEN", "other-value")
            .output()
            .expect("the pool runs");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let (code, stderr) = start(TICKET_CONNECTION);
    assert_eq!(code, Some(2), "{stderr}");
    // it got past its modules to the lease API it wasn't given
    assert!(stderr.contains("ACE_RS_API_URL"), "{stderr}");
    assert!(stderr.contains("ticket_token"), "{stderr}");
    assert!(!stderr.contains("other_token"), "{stderr}");
    assert!(!stderr.contains("ticket-value"), "{stderr}");
    let (code, stderr) =
        start(&TICKET_CONNECTION.replace("request_timeout_seconds: 5", "timeout: 5"));
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains(
            "setup failed: the overlay's connections.tickets.settings: unknown settings key timeout"
        ),
        "{stderr}"
    );
}
