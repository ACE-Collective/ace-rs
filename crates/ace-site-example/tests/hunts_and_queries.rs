use crate::common::*;

/// The overlay that binds the site's ticket system to its hunt type's search and to a query source.
fn ticket_hunt_overlay(url: &str) -> ace_sdk::Overlay {
    ace_sdk::Overlay::from_yaml(&ticket_hunt_yaml(url)).expect("an overlay")
}

fn ticket_hunt_yaml(url: &str) -> String {
    format!(
        "\
connections:
  tickets:
    type: example_ticket_system
    settings:
      url: {url}
      request_timeout_seconds: 5
    secrets:
      token: ticket_token
hunt_types:
  example_tickets:
    connections:
      tickets: tickets
query_sources:
  soc_tickets:
    type: example_tickets
    settings:
      queue: soc
    connections:
      tickets: tickets
secrets:
  ticket_token: env:ACE_RS_TEST_TICKET_TOKEN
"
    )
}

/// The ticket system's answer to `url`, written in the shape its API documents.
async fn ticket_replay(url: &str, body: &str) -> ace_testkit::replay::HttpReplay {
    use ace_testkit::replay::{Answer, HttpReplay, Recording};
    let answer = Answer::new(200, body).content_type("application/json");
    HttpReplay::serve(Recording::new().add("GET", url, answer))
        .await
        .expect("the replay")
}

fn hunter_config(signatures: &Path) -> ace_app::hunter::HunterConfig {
    serde_json::from_value(json!({
        "signatures": signatures,
        "rule_dirs": {"example_tickets": ["."]},
        "instance_type": "dev",
        "poll_seconds": 0.0,
    }))
    .expect("a hunter configuration")
}

#[tokio::test]
async fn jobs_refuse_unfinished_database_maintenance() {
    use ace_testkit::replay::{Answer, HttpReplay, Recording};
    let test = TestDb::new().await;
    sqlx::query("DROP INDEX queue.tasks_pending_depth")
        .execute(test.db().pool())
        .await
        .unwrap();
    let work = tempfile::tempdir().unwrap();
    let hunts = work.path().join("hunts");
    std::fs::create_dir(&hunts).unwrap();
    std::fs::write(hunts.join("tickets.yaml"), TICKET_HUNT).unwrap();
    let config = work.path().join("hunter.json");
    std::fs::write(
        &config,
        json!({
            "signatures": work.path(), "rule_dirs": {"example_tickets": ["hunts"]},
            "instance_type": "dev"
        })
        .to_string(),
    )
    .unwrap();

    let tickets = "https://tickets.site.example";
    // The query spans the ten minutes before noon UTC on November 21, 2026.
    let replay = ticket_replay(
        &format!("{tickets}/api/tickets/search?q=priority%3Ahigh%0Astate%3Aopen&queue=soc&from=1795261800000&to=1795262400000"),
        r#"{"tickets":[{"id":"T-1","host":"ws-001","opened":"2026-11-21T11:55:00Z"}]}"#
    ).await;
    let overlay = work.path().join("overlay.yaml");
    std::fs::write(
        &overlay,
        format!(
            "{}  example_collector_token: env:TEST_TOKEN
  example_export_token: env:TEST_TOKEN
collectors:
  example:
    settings:
      directory: .
exports:
  example_file:
    enabled: true
    settings:
      path: detections.csv
      export_list: [fqdn]
",
            ticket_hunt_yaml(&replay.local_url(tickets))
        ),
    )
    .unwrap();

    let runtime = "http://runtime.example";
    let init = format!("{runtime}/2018-06-01/runtime/init/error");
    let peer = HttpReplay::serve(Recording::new().add("POST", &init, Answer::new(202, "")))
        .await
        .unwrap();
    for (args, client) in [
        (&["collect", "example"][..], "collectors"),
        (&["hunter"], "hunts"),
        (
            &[
                "hunt",
                "execute",
                "example_tickets:high ticket",
                "-s",
                "11/21/2026:11:50:00",
                "-e",
                "11/21/2026:12:00:00",
                "--submit-alerts-local",
            ],
            "hunts",
        ),
        (&["export", "example_file", "--once"], "exports"),
        (&["lambda", "scheduler"], "scheduler"),
    ] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_example-ace"));
        command
            .env_clear()
            .current_dir(work.path())
            .kill_on_drop(true)
            .args(args)
            .env("ACE_RS_DATABASE_URL", database_url(test.name()))
            .env("ACE_RS_OVERLAY", &overlay)
            .env("ACE_RS_HUNTER", &config)
            .env("ACE_RS_TEST_TICKET_TOKEN", "test")
            .env("TEST_TOKEN", "test");
        let code = if client == "scheduler" {
            command.env("AWS_LAMBDA_RUNTIME_API", peer.local_url(runtime));
            2
        } else {
            1
        };
        let out = tokio::time::timeout(Duration::from_secs(120), command.output())
            .await
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("[\"{client}\"]"))
                && stderr.contains("queue.tasks_pending_depth"),
            "{args:?}: {stderr}"
        );
    }
    assert_eq!(peer.requested(), [init]);
    let error: Value = serde_json::from_slice(&peer.requests()[0].body).unwrap();
    assert!(
        error["errorMessage"]
            .as_str()
            .unwrap()
            .contains("queue.tasks_pending_depth"),
        "{error}"
    );
    assert!(!work.path().join("detections.csv").exists());
}

/// A site's hunt type runs through its own search (PLAN.md decision 40): `ace hunter` loads its hunts
/// with the type's validation, finds the type's search, which asks the ticket system through the
/// connection the overlay binds, with its token, and turns the tickets into submissions with the
/// search's link, where it searched and each ticket's time. The token is the hunter's alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_s_hunt_type_runs_its_hunts_through_its_own_search() {
    use ace_hunt::query::schedule::State;
    use chrono::{DateTime, Utc};

    let work = tempfile::tempdir().expect("a directory");
    let hunts = work.path().join("hunts");
    std::fs::create_dir_all(&hunts).expect("a directory");
    std::fs::write(hunts.join("tickets.yaml"), TICKET_HUNT).expect("writes the hunt");
    let now = DateTime::parse_from_rfc3339("2026-11-21T12:00:00Z")
        .expect("a time")
        .with_timezone(&Utc);
    let (from, to) = (
        (now - chrono::TimeDelta::minutes(10)).timestamp_millis(),
        now.timestamp_millis(),
    );
    let original = "https://tickets.site.example";
    let recorded = format!(
        "{original}/api/tickets/search?q=priority%3Ahigh%0Astate%3Aopen&queue=soc&from={from}&to={to}"
    );
    let replay = ticket_replay(
        &recorded,
        r#"{"tickets": [
            {"id": "T-1", "host": "ws-001", "opened": "2026-11-21T11:55:00Z"},
            {"id": "T-2", "host": "ws-002"}
        ]}"#,
    )
    .await;
    let app = ace_site_example::app();
    let overlay = ticket_hunt_overlay(&replay.local_url(original));
    app.check_overlay(&overlay)
        .expect("the overlay is the binary's");
    // the hunter resolves the connection's token, which `ace serve` and the pools never do
    assert_eq!(app.hunter_secret_names(&overlay), ["ticket_token"]);
    let secrets =
        ace_sdk::Secrets::new().with("ticket_token", ace_sdk::Secret::new("t0ken".to_owned()));
    let hunter = ace_app::hunter::Hunter::for_app(hunter_config(&hunts), &secrets, &app, &overlay)
        .expect("a hunter");
    let kind = app
        .hunt_types()
        .iter()
        .find(|k| k.name() == "example_tickets")
        .expect("the site's hunt type");
    let loaded = hunter.load(kind.as_ref());
    assert_eq!(loaded.len(), 1);
    let hunt = loaded[0].result.clone().expect("the hunt loads");

    let tick = hunter
        .tick(
            &hunt,
            &State::default(),
            "unknown",
            now,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await;
    assert_eq!(
        (tick.skipped.as_deref(), tick.error.as_deref()),
        (None, None)
    );
    assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    let requests = replay.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("authorization"), Some("Bearer t0ken"));
    let ran = tick.search.expect("what the search ran");
    assert_eq!(ran.query, "priority:high\nstate:open");
    let submissions = &tick.processed.submissions;
    assert_eq!(submissions.len(), 2);
    for submission in submissions {
        assert_eq!(submission.tool_instance, replay.local_url(original));
        assert_eq!(
            submission.details["search_link"],
            json!(format!(
                "{}/search?q=priority%3Ahigh%0Astate%3Aopen&queue=soc",
                replay.local_url(original)
            ))
        );
        assert_eq!(
            submission.extensions["alert_template"],
            "example/ticket.html"
        );
    }
    // a ticket's time is its event's; one with none takes the query's
    let times: Vec<String> = submissions
        .iter()
        .map(|s| s.event_time.to_rfc3339())
        .collect();
    assert_eq!(
        times,
        ["2026-11-21T11:55:00+00:00", "2026-11-21T12:00:00+00:00"]
    );
}

/// A site's allowlist script: it prints `allowlisted` for a host on its list whose entry hasn't
/// expired by the script's `today`, and nothing otherwise.
struct Allowlist {
    host: &'static str,
    expires: chrono::NaiveDate,
}

impl ace_hunt::correlate::script::Script for Allowlist {
    fn run(
        &self,
        call: &ace_hunt::correlate::script::ScriptCall<'_>,
    ) -> Result<String, ace_hunt::correlate::script::ScriptExit> {
        let listed = call.argv.first().map(String::as_str) == Some(self.host);
        Ok(if listed && call.today <= self.expires {
            "allowlisted".to_owned()
        } else {
            String::new()
        })
    }
}

/// A correlation is at its hunt run's time, not the wall clock's: a script's `today` is the date of
/// the run's `now`. A replay of a run recorded while an allowlist entry held keeps it filtering
/// after the entry expires on the clock, as a site's test that replays a recorded hunt needs.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_s_correlation_is_at_the_run_s_time_not_the_clock_s() {
    use chrono::{DateTime, NaiveDate, Utc};

    // the run is long before its entry expires, which is long before this test can run
    let now = DateTime::parse_from_rfc3339("2025-03-01T12:00:00Z")
        .expect("a time")
        .with_timezone(&Utc);
    let expires = NaiveDate::from_ymd_opt(2025, 6, 30).expect("a date");
    assert!(Utc::now().date_naive() > expires);

    let work = tempfile::tempdir().expect("a directory");
    let hunts = work.path().join("hunts");
    std::fs::create_dir_all(hunts.join("scripts")).expect("a directory");
    let script = hunts.join("scripts/allowlist.py");
    std::fs::write(&script, "").expect("writes the script");
    let hunt_text = format!(
        "{TICKET_HUNT}  correlate:
    logic:
      - transform:
          property_name: allowlisted
          command:
            type: executable
            path: {}
            args: ['{{{{ _event.host }}}}']
      - when: '{{{{ _event.allowlisted }}}}'
        execute:
          - action: filter
",
        script.display()
    );
    std::fs::write(hunts.join("tickets.yaml"), hunt_text).expect("writes the hunt");

    let original = "https://tickets.site.example";
    let (from, to) = (
        (now - chrono::TimeDelta::minutes(10)).timestamp_millis(),
        now.timestamp_millis(),
    );
    let replay = ticket_replay(
        &format!(
            "{original}/api/tickets/search?q=priority%3Ahigh%0Astate%3Aopen&queue=soc&from={from}&to={to}"
        ),
        r#"{"tickets": [
            {"id": "T-1", "host": "ws-001", "opened": "2025-03-01T11:55:00Z"},
            {"id": "T-2", "host": "ws-002", "opened": "2025-03-01T11:56:00Z"}
        ]}"#,
    )
    .await;
    let app = ace_site_example::app().hunt_script(
        "hunts/scripts/allowlist.py",
        "allowlist",
        move |_, _| {
            Ok(std::sync::Arc::new(Allowlist {
                host: "ws-001",
                expires,
            }))
        },
    );
    let overlay = ticket_hunt_overlay(&replay.local_url(original));
    let secrets =
        ace_sdk::Secrets::new().with("ticket_token", ace_sdk::Secret::new("t0ken".to_owned()));
    let hunter = ace_app::hunter::Hunter::prepared(hunter_config(&hunts), &secrets, &app, &overlay)
        .expect("a hunter");
    let kind = app
        .hunt_types()
        .iter()
        .find(|k| k.name() == "example_tickets")
        .expect("the site's hunt type");
    let loaded = hunter.load(kind.as_ref());
    assert_eq!(loaded.len(), 1);
    let hunt = loaded[0].result.clone().expect("the hunt loads");

    let tick = hunter
        .execute(
            &hunt,
            None,
            None,
            "unknown",
            now,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await;
    assert_eq!(
        (tick.skipped.as_deref(), tick.error.as_deref()),
        (None, None)
    );
    assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    // ws-001's entry held on the run's day, so only ws-002's ticket alerts
    let hosts: Vec<&str> = tick
        .processed
        .submissions
        .iter()
        .flat_map(|s| s.observables.iter())
        .filter(|o| o.kind == "hostname")
        .map(|o| o.value.as_str())
        .collect();
    assert_eq!(hosts, ["ws-002"]);
}

/// A hunt's own `timestamp_field` times its rows (PLAN.md decisions 42 and 43), as a site's
/// hunts may name theirs: the type reads a ticket's time from the field the hunt names, `opened`
/// when it names none, and a ticket without it has none, so its submission takes the query's.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_s_timestamp_field_times_its_rows() {
    use chrono::{DateTime, Utc};

    let work = tempfile::tempdir().expect("a directory");
    let load = |text: &str| {
        let path = work.path().join("tickets.yaml");
        std::fs::write(&path, text).expect("writes the hunt");
        ace_hunt::load_hunt(
            &path,
            &ace_site_example::hunt::TicketHunts,
            &ace_hunt::LoadOptions::default(),
        )
        .expect("the hunt loads")
        .config
    };
    let opened = load(TICKET_HUNT);
    assert_eq!(opened.settings["timestamp_field"], "opened");
    let closed = load(&TICKET_HUNT.replace(
        "  queue: soc\n",
        "  queue: soc\n  timestamp_field: closed\n",
    ));
    assert_eq!(closed.settings["timestamp_field"], "closed");
    // a field that isn't text is refused as the model's own
    let path = work.path().join("bad.yaml");
    std::fs::write(
        &path,
        TICKET_HUNT.replace(
            "  queue: soc\n",
            "  queue: soc\n  timestamp_field: [closed]\n",
        ),
    )
    .expect("writes the hunt");
    let refused = ace_hunt::load_hunt(
        &path,
        &ace_site_example::hunt::TicketHunts,
        &ace_hunt::LoadOptions::default(),
    )
    .expect_err("refused");
    assert!(refused.to_string().contains("timestamp_field"), "{refused}");

    use ace_hunt::HuntType;
    let kind = ace_site_example::hunt::TicketHunts;
    let ticket =
        json!({"id": "T-1", "opened": "2026-11-21T11:55:00Z", "closed": "2026-11-21T11:58:00Z"});
    let ticket = ticket.as_object().expect("an object");
    let now = Utc::now();
    let at = |t: &str| {
        Some(
            DateTime::parse_from_rfc3339(t)
                .expect("a time")
                .with_timezone(&Utc),
        )
    };
    assert_eq!(
        kind.event_time(&opened, ticket, now),
        at("2026-11-21T11:55:00Z")
    );
    assert_eq!(
        kind.event_time(&closed, ticket, now),
        at("2026-11-21T11:58:00Z")
    );
    let open = json!({"id": "T-2", "opened": "2026-11-21T11:55:00Z"});
    assert_eq!(
        kind.event_time(&closed, open.as_object().expect("an object"), now),
        None
    );
}

/// A validation run of a site's hunt through its `ace serve` (the `hunt` router, PLAN.md decision
/// 43) times each row as `ace hunter` does: by the hunt type's own `event_time`, here the ticket's
/// time in the hunt's `timestamp_field`, though `ace serve` builds no search. A ticket without the
/// field takes the query's time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_validation_run_times_each_row_by_the_hunt_s_timestamp_field() {
    let test_db = TestDb::new().await;
    let dir = tempfile::tempdir().expect("a directory");
    let made = Command::new(env!("CARGO_BIN_EXE_example-ace"))
        .args(["user", "create-key", "hunt-test", "--grant", "hunt:write"])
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
    let port = free_port();
    let web_port = free_port();
    let web = format!("http://127.0.0.1:{web_port}");
    let mut serve = Command::new(env!("CARGO_BIN_EXE_example-ace"));
    serve
        .arg("serve")
        .env("ACE_RS_DATABASE_URL", database_url(test_db.name()))
        .env("ACE_RS_API_LISTEN", format!("127.0.0.1:{port}"))
        .env("ACE_RS_CACHE_DIR", dir.path().join("cache"))
        .env("ACE_RS_POOL_TOKEN_LOOKUPS", POOL_TOKEN)
        .env("ACE_RS_WEB_LISTEN", format!("127.0.0.1:{web_port}"))
        .env("ACE_RS_LOG", "info")
        .env_remove("ACE_RS_POOLS")
        .env_remove("ACE_RS_OVERLAY")
        .env_remove("ACE_RS_SIGNATURES_REPO")
        .env_remove("ACE_RS_OTLP_ENDPOINT");
    let mut core = Process::start(serve, &dir.path().join("ace.log"));
    let http = reqwest::Client::new();
    wait_for("the site's ace serves", Duration::from_secs(60), || {
        let request = http.get(format!("http://127.0.0.1:{port}/healthz")).send();
        async move { request.await.ok().filter(|r| r.status().is_success()) }
    })
    .await;

    let hunt = TICKET_HUNT.replace(
        "  queue: soc\n",
        "  queue: soc\n  timestamp_field: closed\n",
    );
    let rows = json!([
        {"host": "a.example", "opened": "2026-11-21T11:00:00Z", "closed": "2026-11-21T11:30:00Z"},
        {"host": "b.example", "opened": "2026-11-21T11:05:00Z", "closed": "2026-11-21T11:45:00Z"},
        {"host": "c.example", "opened": "2026-11-21T11:10:00Z"},
    ]);
    let before = chrono::Utc::now();
    let response = http
        .post(format!("{web}/api/hunts/v1/validate"))
        .bearer_auth(&token)
        .json(&json!({
            "compiled_hunt": {
                "target": "hunts/example_tickets/tickets.yaml",
                "assets": [{
                    "kind": "yaml",
                    "path": "hunts/example_tickets/tickets.yaml",
                    "content": hunt,
                }],
            },
            "execution_arguments": {"query_results": rows},
        }))
        .send()
        .await
        .expect("answered");
    let status = response.status();
    let body: Value = response.json().await.expect("JSON");
    let core_log = core.stop();
    assert_eq!(status, 200, "{body}\n{core_log}");
    assert_eq!(body["valid"], true, "{body}");
    let roots = body["roots"].as_array().expect("roots");
    // one root a ticket, in the tickets' order
    let sources: Vec<&str> = roots
        .iter()
        .map(|r| r["event_time_source"].as_str().expect("a source"))
        .collect();
    assert_eq!(sources, ["event", "event", "query_time"], "{body}");
    let time = |root: &Value| {
        chrono::DateTime::parse_from_rfc3339(root["event_time"].as_str().expect("a time"))
            .expect("reads")
            .with_timezone(&chrono::Utc)
    };
    assert_eq!(time(&roots[0]).to_rfc3339(), "2026-11-21T11:30:00+00:00");
    assert_eq!(time(&roots[1]).to_rfc3339(), "2026-11-21T11:45:00+00:00");
    assert!(time(&roots[2]) >= before, "{body}");
}

/// A hunt of a type the binary has no search for loads, and the hunter skips it, saying why, as it
/// does one whose search the binary has without the type; a search that fails to build, here for
/// the connection the overlay doesn't bind, has its hunts skipped with its reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_type_without_a_search_is_skipped_saying_why() {
    use ace_hunt::query::schedule::State;

    let work = tempfile::tempdir().expect("a directory");
    std::fs::write(work.path().join("tickets.yaml"), TICKET_HUNT).expect("writes the hunt");
    let now = chrono::Utc::now();
    let kind = ace_site_example::hunt::TicketHunts;
    // the type alone, as a binary that adds its validation and not its search
    let app = ace_app::App::new().hunt_type(kind.clone());
    let hunter = ace_app::hunter::Hunter::for_app(
        hunter_config(work.path()),
        &ace_sdk::Secrets::new(),
        &app,
        &ace_sdk::Overlay::default(),
    )
    .expect("a hunter");
    let hunt = hunter.load(&kind)[0].result.clone().expect("loads");
    let tick = hunter
        .tick(
            &hunt,
            &State::default(),
            "unknown",
            now,
            &Default::default(),
        )
        .await;
    assert_eq!(
        tick.skipped.as_deref(),
        Some("this binary has no search for example_tickets hunts")
    );
    // the search alone, with no type to time its rows (PLAN.md decision 43)
    let app = ace_app::App::new().hunt_search(
        ace_site_example::hunt::TICKET_HUNTS,
        ace_site_example::hunt::SLOTS,
        ace_site_example::hunt::build_search,
    );
    let hunter = ace_app::hunter::Hunter::for_app(
        hunter_config(work.path()),
        &ace_sdk::Secrets::new(),
        &app,
        &ticket_hunt_overlay("https://tickets.site.example"),
    )
    .expect("a hunter");
    let tick = hunter
        .tick(
            &hunt,
            &State::default(),
            "unknown",
            now,
            &Default::default(),
        )
        .await;
    assert_eq!(
        tick.skipped.as_deref(),
        Some("this binary has no example_tickets hunt type")
    );
    // the site's search with no connection bound: its settings are the defaults, and it has no token
    let app = ace_site_example::app();
    let hunter = ace_app::hunter::Hunter::for_app(
        hunter_config(work.path()),
        &ace_sdk::Secrets::new(),
        &app,
        &ace_sdk::Overlay::default(),
    )
    .expect("a hunter");
    let tick = hunter
        .tick(
            &hunt,
            &State::default(),
            "unknown",
            now,
            &Default::default(),
        )
        .await;
    assert_eq!(
        tick.skipped.as_deref(),
        Some(
            "example_tickets hunts' search failed to load: example_tickets: no connection is bound \
             to the slot tickets"
        )
    );
}

/// The site's query source type (PLAN.md decision 40): an entry of the overlay's `query_sources:`
/// builds with its settings and connection, and runs a correlation's query against the ticket system
/// on the runtime's thread as the engine calls it; `ace serve`'s copy has its time field and runs
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_s_query_source_runs_a_correlation_s_query() {
    use ace_hunt::correlate::time::Time;
    use chrono::{DateTime, Utc};

    let original = "https://tickets.site.example";
    let start = DateTime::parse_from_rfc3339("2026-11-21T11:00:00Z")
        .expect("a time")
        .with_timezone(&Utc);
    let end = start + chrono::TimeDelta::hours(1);
    let recorded = format!(
        "{original}/api/tickets/search?q=host%3Aws-001&queue=soc&from={}&to={}",
        start.timestamp_millis(),
        end.timestamp_millis()
    );
    let replay = ticket_replay(
        &recorded,
        r#"{"tickets": [{"id": "T-9", "opened": "2026-11-21T11:30:00Z"}]}"#,
    )
    .await;
    let overlay = ticket_hunt_overlay(&replay.local_url(original));
    let app = ace_site_example::app();
    let types = app.query_source_types();
    assert_eq!(
        types.keys().map(String::as_str).collect::<Vec<_>>(),
        ["example_tickets", "splunk"]
    );
    let entry = &overlay.query_sources.as_ref().expect("sources")["soc_tickets"];
    let bindings = overlay
        .bind(
            "query_sources.soc_tickets.connections",
            ace_site_example::hunt::SLOTS,
            &entry.connections,
        )
        .expect("binds");
    let secrets =
        ace_sdk::Secrets::new().with("ticket_token", ace_sdk::Secret::new("t0ken".to_owned()));
    let setup = ace_app::hunter::SearchSetup::new("soc_tickets", entry.settings.clone())
        .with_connections(ace_sdk::Connections::resolve(&bindings, &secrets));
    let source = (types["example_tickets"].build)(&setup).expect("builds");
    assert_eq!(source.default_time_field(), Some("opened"));
    let rows = tokio::task::block_in_place(|| {
        source.execute_query(
            "host:ws-001",
            Time::from(start),
            Time::from(end),
            chrono::TimeDelta::seconds(5),
            &serde_json::Map::new(),
        )
    })
    .expect("the rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "T-9");
    assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());

    let validating = ace_app::hunter::validation_sources(&app, &overlay);
    assert_eq!(validating.names(), ["soc_tickets"]);
    let held = validating.get("soc_tickets").expect("built");
    assert_eq!(held.default_time_format(), Some("iso8601"));
    let refused = held
        .execute_query(
            "host:ws-001",
            Time::from(start),
            Time::from(end),
            chrono::TimeDelta::seconds(5),
            &serde_json::Map::new(),
        )
        .expect_err("ace serve runs no query");
    assert!(refused.contains("only in ace hunter"), "{refused}");
    assert_eq!(
        replay.requests().len(),
        1,
        "nothing more reached the system"
    );
}

/// What the binary refuses of the overlay's `hunt_types:` and `query_sources:` (PLAN.md decision 40),
/// each with its path, when any `ace` command starts.
#[test]
fn the_overlay_s_hunt_types_and_query_sources_are_checked() {
    let app = ace_site_example::app();
    let overlay = ticket_hunt_overlay("https://tickets.site.example");
    app.check_overlay(&overlay)
        .expect("the overlay is the binary's");
    let refused = |yaml: &str| {
        app.check_overlay(&ace_sdk::Overlay::from_yaml(yaml).expect("an overlay"))
            .expect_err("refused")
    };
    assert_eq!(
        refused("hunt_types: {logscale: {}}"),
        "the overlay's hunt_types.logscale: this binary has no search for the hunt type logscale"
    );
    assert_eq!(
        refused("query_sources: {lake: {type: lake}}"),
        "the overlay's query_sources.lake: this binary has no query source type lake"
    );
    let unknown_slot = refused(
        "connections: {tickets: {type: example_ticket_system}}\n\
         query_sources: {soc: {type: example_tickets, connections: {nowhere: tickets}}}",
    );
    assert!(
        unknown_slot.contains("query_sources.soc.connections.nowhere"),
        "{unknown_slot}"
    );
    // a search for a hunt type the binary hasn't is the list's mistake
    let wrong = ace_app::App::new().hunt_search(
        "example_tickets",
        &[],
        ace_site_example::hunt::build_search,
    );
    assert_eq!(
        wrong.check_overlay(&ace_sdk::Overlay::default()),
        Err(
            "the binary's list: a search for the hunt type example_tickets, which it hasn't"
                .to_owned()
        )
    );
}

/// A summary chosen by the template its hunt names (PLAN.md decision 40), ace3's `alert_template`:
/// it comes before the alert's type, and a name with no summary falls back to the type.
#[test]
fn the_site_binary_draws_the_summary_a_hunt_names() {
    let app = ace_site_example::app();
    let summaries = app.alert_summaries();
    assert_eq!(
        summaries.templates().collect::<Vec<_>>(),
        ["analysis/custom/hunter_splunk.html", "example/ticket.html"]
    );
    let at = chrono::Utc::now();
    let tree = |origin: Value| ace_service::AlertTree {
        alert: ace_service::Alert {
            summary: ace_service::AlertSummary {
                id: Uuid::nil(),
                title: "a hunt alert".to_owned(),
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
            observables: 0,
            files: 0,
            detections: 0,
            pivot_links: Vec::new(),
        },
        observables: Vec::new(),
        top: Vec::new(),
        additions: Vec::new(),
        root_detections: Vec::new(),
        truncated: false,
        origin,
    };
    let draw = |tree: &ace_service::AlertTree| {
        let alert_type = tree.alert_type().unwrap_or_default().to_owned();
        summaries.draw(&ace_gui::SummaryInput::new(&alert_type, &tree.origin, tree))
    };
    let named = |template: &str| {
        tree(json!({
            "alert_type": "hunter - example - tickets",
            "details": {"ticket_queue": "soc", "query": "priority:high"},
            "extensions": {"alert_template": template},
        }))
    };
    let drawn = draw(&named("example/ticket.html")).expect("the named summary");
    assert_eq!(drawn.alert_type, "example/ticket.html");
    assert!(
        drawn
            .html
            .as_str()
            .contains("<dt>Ticket queue</dt><dd>soc</dd>")
    );
    // ace3's name for its hunter template is the hunt summary's
    let drawn = draw(&named(" analysis/custom/hunter_splunk.html ")).expect("the hunt summary");
    assert_eq!(drawn.alert_type, "analysis/custom/hunter_splunk.html");
    // a name the binary has no summary for falls back to the type's
    let drawn = draw(&named("vendor/unknown.html")).expect("the type's summary");
    assert_eq!(drawn.alert_type, "hunter");
    // and a named summary draws an alert with no type
    let untyped = tree(json!({
        "details": {"ticket_queue": "soc"},
        "extensions": {"alert_template": "example/ticket.html"},
    }));
    assert_eq!(
        draw(&untyped).map(|d| d.alert_type),
        Some("example/ticket.html")
    );
}

/// PLAN.md decision 52: the Splunk module takes every type of the binary, so an overlay instance on
/// the site's own type loads, and a module that takes only its inputs still refuses another type.
#[test]
fn a_splunk_instance_takes_a_site_s_own_type() {
    ace_results::install_types(ace_site_example::OBSERVABLE_TYPES).expect("the site's types");
    let app = ace_site_example::app();
    let overlay = ace_sdk::Overlay::from_yaml(
        "modules:
  splunk_api:
    instances:
      tickets_seen:
        inputs: [example_ticket]
        groups: [correlation]
        settings:
          query: index=example <O_VALUE> <TIMESPEC>
          time_ranges:
            TIMESPEC: {duration_before: '07:00:00:00', duration_after: '00:00:01:00'}
          required_directives: [pivot_on_ticket]
          pivot_links:
            - {url: '{{ link }}', text: '{{ ticket }}', icon: example_portal, limit: 5,
               overflow: {url: '{{ search_link }}', text: '{{ overflow_count }} more'}}
",
    )
    .expect("parses");
    assert_eq!(app.check_overlay(&overlay), Ok(()));
    let manifests = [ace_mod_splunk::MANIFEST];
    let components = overlay.components(&manifests).expect("components");
    let instance = &components[0];
    assert_eq!(instance.key, "tickets_seen");
    assert!(instance.accepts(ace_site_example::TICKET));
    assert!(!instance.accepts(ace_results::ObservableKind::Fqdn));
    assert!(!instance.takes.is_everything(), "its required directive");
    // the module as itself takes the site's type too
    assert!(ace_sdk::Component::of(manifests[0]).accepts(ace_site_example::TICKET));
    // a module that takes only its inputs refuses a type it doesn't take
    let refused = ace_sdk::Overlay::from_yaml(
        "modules:\n  example_ticket_lookup:\n    instances:\n      on_hosts:\n        inputs: [hostname]\n",
    )
    .expect("parses")
    .components(&[ace_sdk::Manifest::lookup::<ace_site_example::TicketLookup>()]);
    assert!(
        matches!(refused, Err(ace_sdk::OverlayError::Input { .. })),
        "{refused:?}"
    );
}

#[tokio::test]
async fn backfill_coverage_reads_database_url_secret() {
    let test_db = TestDb::new().await;
    let url = database_url(test_db.name());
    let dir = tempfile::tempdir().expect("tempdir");
    let secret_path = dir.path().join("db_url");
    std::fs::write(&secret_path, &url).expect("writes db url secret");

    let output = Command::new(env!("CARGO_BIN_EXE_example-ace"))
        .args(["remediation", "backfill-coverage", "--batch-size", "10"])
        .env_remove("ACE_RS_DATABASE_URL")
        .env(
            "ACE_RS_DATABASE_URL_SECRET",
            format!("file:{}", secret_path.display()),
        )
        .output()
        .expect("runs backfill-coverage");

    assert!(
        output.status.success(),
        "expected backfill-coverage to accept ACE_RS_DATABASE_URL_SECRET, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("backfilled remediation coverage: 0 root(s) refreshed"),
        "unexpected stdout: {stdout}"
    );
}
