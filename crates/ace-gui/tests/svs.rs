use crate::common::*;

fn svs_at() -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a time")
}

fn svs_actor() -> RecordedActor {
    RecordedActor {
        kind: "api_key".to_owned(),
        id: "k".to_owned(),
        name: Some(HOSTILE.to_owned()),
    }
}

/// A run with text from its launcher in every field that can hold it.
fn fixture_run_row() -> RunRow {
    let at = svs_at();
    RunRow {
        run: Run {
            uuid: uuid::Uuid::from_u128(0x5b),
            test_guid: uuid::Uuid::from_u128(0x7e57),
            platform: "windows".to_owned(),
            test_content_hash: "0".repeat(64),
            catalog_commit: "a".repeat(40),
            state: ace_core::svs::RunState::Ended,
            marker: "svs-aaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            launcher: HOSTILE.to_owned(),
            batch_id: Some(HOSTILE.to_owned()),
            extra: serde_json::json!({"ticket": "<b>42</b>"}),
            registered_by: Some(svs_actor()),
            created_at: at,
            started_at: Some(at),
            executed_at: Some(at),
            cleanup_at: None,
            exit_code: Some(1),
            launcher_error: Some(HOSTILE.to_owned()),
            ended_at: Some(at),
            end_reason: Some(HOSTILE.to_owned()),
            canceled_at: None,
            closed_at: None,
            close_reason: Some(HOSTILE.to_owned()),
            error_reason: Some(HOSTILE.to_owned()),
            observation_seconds: 5400,
            attribution_seconds: 90000,
            observation_ends_at: Some(at),
            attribution_ends_at: Some(at),
            holds_host: true,
            warnings: vec!["no <b>hunts</b> recorded".to_owned()],
            updated_at: at,
            targets: vec![RunTarget {
                hostname: HOSTILE.to_owned(),
                username: Some(HOSTILE.to_owned()),
                host: "win10-01".to_owned(),
                fqdn: None,
                user: None,
            }],
        },
        test_name: Some(HOSTILE.to_owned()),
        technique: Some("T1059.001".to_owned()),
        technique_name: Some(HOSTILE.to_owned()),
        owner: Some(HOSTILE.to_owned()),
        reviewer: None,
        reviewed_at: None,
        changed_since_review: false,
        needs_attention: true,
        summary: RunSummary {
            hit: 1,
            missing: 1,
            possibly_suppressed: 1,
            candidate: 2,
            alerts: 3,
            marker_alerts: 2,
            context_alerts: 1,
            late_alerts: 1,
            result_stale: true,
            ..RunSummary::default()
        },
    }
}

fn fixture_run_result(id: i64, signature: &str, status: Option<&str>) -> RunResult {
    RunResult {
        id,
        run: uuid::Uuid::from_u128(0x5b),
        signature_uuid: signature.to_owned(),
        signature_family: Some(HOSTILE.to_owned()),
        signature_name: Some(HOSTILE.to_owned()),
        status: status.map(str::to_owned),
        alert_count: 2,
        late_only: true,
        context_only: true,
        fallback_time: true,
        content_hash: None,
        suppressing_alert: (status == Some("possibly_suppressed"))
            .then(|| uuid::Uuid::from_u128(0xa1e7)),
        reviewed_status: status.is_none().then(|| "hit".to_owned()),
        reviewed_alert_count: None,
        reviewed_late_only: None,
        reviewed_content_hash: None,
        updated_at: svs_at(),
    }
}

fn fixture_host() -> TestHost {
    TestHost {
        id: 7,
        hostname: "win10-01".to_owned(),
        fqdn: Some("win10-01.lab.example".to_owned()),
        usernames: vec!["svc_art".to_owned(), "other".to_owned()],
        ips: vec!["10.0.0.5".to_owned()],
        platform: Some("linux".to_owned()),
        notes: Some(HOSTILE.to_owned()),
        created_by: Some(svs_actor()),
        created_at: svs_at(),
        updated_at: svs_at(),
    }
}

/// The SVS area's views, called directly: the runs with their filters, pages and exports, the batches, a
/// run's page with its result's decisions by what its viewer holds, its history, comments and event log,
/// and the test hosts with their forms, each with hostile text escaped and nothing inline.
#[test]
fn the_svs_views_draw_runs_a_run_and_test_hosts() {
    let layout = || Layout::new("n", Theme::default(), Some("analyst".to_owned()), "/svs");
    let tabs = |admin| Tabs {
        open: "runs",
        admin,
    };
    let share = SuppressionShare {
        missing: 4,
        possibly_suppressed: 1,
        reviewed_runs: 60,
        first_reviewed_at: Some(svs_at()),
        trigger_reached: true,
    };
    let row = fixture_run_row();
    let filters = vec!["state:ended".to_owned()];
    let query = RunQuery {
        filters: vec![FilterEntry::text("State", false, &["ended"])],
        ..RunQuery::default()
    };
    let list = drawn_safely(&RunsPage {
        quick: Default::default(),
        layout: layout(),
        view: runs_view(
            tabs(false),
            &query,
            &filters,
            1,
            &share,
            std::slice::from_ref(&row),
            Some("c1"),
            Some("c2"),
            false,
            None,
        ),
    });
    assert!(
        list.contains(&format!(
            r#"<a href="{}">2023-11-14 22:13:20 UTC</a>"#,
            run_href(row.run.uuid)
        )),
        "{list}"
    );
    assert!(list.contains(HOSTILE_ESCAPED), "{list}");
    assert!(
        list.contains(r#"<span class="badge disposition-warning">ended</span> <span class="muted">needs attention</span>"#),
        "{list}"
    );
    assert!(list.contains(r#"<td class="num">1/3 <span"#), "{list}");
    assert!(
        list.contains(r#"<a href="/svs/runs?f=state%3Aended">First</a>"#)
            && list.contains(
                r#"<a href="/svs/runs?f=state%3Aended&#38;cursor=c2" rel="next">Next</a>"#
            ),
        "{list}"
    );
    assert!(
        list.contains(r#"href="/api/svs/v1/runs/export/csv?f=state%3Aended""#)
            && list.contains(r#"href="/svs/runs/batches?f=state%3Aended""#),
        "{list}"
    );
    assert!(
        list.contains(r#"id="filter-state" name="state" value="ended""#),
        "{list}"
    );
    // the batch is a link to its runs, its id percent-encoded in the filter
    assert!(list.contains(r#"<a href="/svs/runs?f=batch%3A"#), "{list}");
    assert!(
        list.contains("1 of 4 expected signatures missing from 60 reviewed runs were possibly suppressed (25%). Keeping the hunter from suppressing test targets is worth reconsidering."),
        "{list}"
    );
    // only an admin gets the Test hosts tab
    assert!(!list.contains(r#"href="/svs/test-hosts""#), "{list}");
    let empty = drawn_safely(&RunsPage {
        quick: Default::default(),
        layout: layout(),
        view: runs_view(
            tabs(true),
            &RunQuery::default(),
            &[],
            0,
            &SuppressionShare {
                missing: 0,
                possibly_suppressed: 0,
                reviewed_runs: 0,
                first_reviewed_at: None,
                trigger_reached: false,
            },
            &[],
            None,
            None,
            false,
            None,
        ),
    });
    assert!(
        empty.contains("No runs.")
            && empty.contains(r#"href="/svs/test-hosts""#)
            && !empty.contains("possibly suppressed"),
        "{empty}"
    );

    let batch = RunBatch {
        batch_id: HOSTILE.to_owned(),
        runs: 3,
        states: vec![
            (ace_core::svs::RunState::Created, 0),
            (ace_core::svs::RunState::Ended, 2),
            (ace_core::svs::RunState::Started, 1),
        ],
        needs_attention: 2,
        first_created_at: svs_at(),
        last_created_at: svs_at(),
        result_hit: 1,
        result_expected: 4,
        result_missing: 3,
        result_candidate: 0,
    };
    let batches = drawn_safely(&BatchesPage {
        layout: layout(),
        view: batches_view(tabs(false), &query, &filters, &[batch], None, Some("b2")),
    });
    assert!(
        batches.contains("<td>2 ended, 1 started</td>")
            && batches.contains(r#"<td class="num">1/4</td>"#),
        "{batches}"
    );
    assert!(
        batches.contains(
            r#"<a href="/svs/runs/batches?f=state%3Aended&#38;cursor=b2" rel="next">Next</a>"#
        ) && batches.contains(r#"href="/api/svs/v1/runs/batches/export/ndjson?f=state%3Aended""#),
        "{batches}"
    );

    // the run page
    let results = [
        fixture_run_result(1, "sig-candidate", Some("candidate")),
        fixture_run_result(2, "sig-hit", Some("hit")),
        fixture_run_result(3, "sig-ignored", Some("ignored")),
        fixture_run_result(4, "sig-suppressed", Some("possibly_suppressed")),
        fixture_run_result(5, "sig-left", None),
    ];
    let history = RunHistory {
        runs: vec![HistoryRun {
            run: uuid::Uuid::from_u128(0x01d),
            state: ace_core::svs::RunState::Reviewed,
            created_at: svs_at(),
            reviewed_at: Some(svs_at()),
        }],
        signatures: results
            .iter()
            .map(|result| SignatureHistory {
                signature_uuid: result.signature_uuid.clone(),
                statuses: vec![(result.id == 2).then(|| "missing".to_owned())],
            })
            .collect(),
    };
    let ignore = |test: Option<u128>| Ignore {
        test_guid: test.map(uuid::Uuid::from_u128),
        signature_uuid: "sig-ignored".to_owned(),
        signature_family: None,
        signature_name: None,
        reason: None,
        created_by: Some(svs_actor()),
        created_at: svs_at(),
        updated_at: svs_at(),
    };
    let ignores = [ignore(Some(0x7e57)), ignore(None)];
    let comment = |id: i64, user: &str| RunComment {
        id,
        run: row.run.uuid,
        user: Some(user.to_owned()),
        comment: HOSTILE.to_owned(),
        created_at: svs_at(),
        updated_at: svs_at() + chrono::TimeDelta::minutes(5),
    };
    let comments = [comment(1, "analyst"), comment(2, "someone-else")];
    let events = [RunEvent {
        id: 1,
        kind: "transition".to_owned(),
        from_state: Some(ace_core::svs::RunState::Started),
        to_state: Some(ace_core::svs::RunState::Ended),
        actor: Some(svs_actor()),
        details: Some(serde_json::json!({"reason": "<b>nothing fired</b>"})),
        created_at: svs_at(),
    }];
    let data = |manage: bool, admin: bool, log_search: Option<&str>| RunPageData {
        row: &row,
        launcher_output: Some(HOSTILE),
        log_search: log_search.map(str::to_owned),
        results: &results,
        result_stale: true,
        computed_at: Some(svs_at()),
        history: &history,
        ignores: &ignores,
        comments: &comments,
        events: &events,
        alerts: &[],
        more_alerts: false,
        blockers: None,
        viewer: Some("analyst"),
        manage,
        admin,
        samples: false,
        notice: Some("The comment is added.".to_owned()),
    };
    let page = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(
            tabs(false),
            &data(false, false, Some("https://logs.example/search?q=svs-aaa")),
        ),
    });
    assert!(
        page.contains(r#"<a href="https://logs.example/search?q=svs-aaa" rel="noopener noreferrer">Search the logs for this run</a>"#),
        "{page}"
    );
    assert!(
        page.contains("<tr><th>Observation window</th><td class=\"qa-text\">1 h 30 min, until 2023-11-14 22:13:20 UTC</td></tr>")
            && page.contains("25 h, until 2023-11-14 22:13:20 UTC, holding its hosts")
            // what its registration warned of, escaped
            && page.contains("<tr><th>Warnings</th><td class=\"qa-text\">no &#60;b&#62;hunts&#60;/b&#62; recorded</td></tr>")
            && !page.contains("no <b>hunts</b>"),
        "{page}"
    );
    assert!(
        page.contains("3 (2 by a marker, 1 by context alone, 1 late)")
            && page.contains("Something changed since this result was computed."),
        "{page}"
    );
    assert!(
        page.contains(r#"<span class="badge disposition-warning">candidate</span> <span class="muted">late, context only, fallback time</span>"#)
            && page.contains(r#"<span class="badge disposition-secondary">left the result</span>"#)
            && page.contains(r#"<a href="/alerts/00000000-0000-0000-0000-00000000a1e7">the alert that may have suppressed it</a>"#),
        "{page}"
    );
    // the earlier run is a column, and the hit was missing there
    assert!(
        page.contains(r#"<a href="/svs/runs/00000000-0000-0000-0000-00000000001d""#)
            && page.contains("<td>missing</td>"),
        "{page}"
    );
    assert!(
        page.contains("&#60;b&#62;nothing fired&#60;/b&#62;")
            && page.contains("&#60;b&#62;42&#60;/b&#62;")
            && page.contains("started → ended"),
        "{page}"
    );
    assert!(
        page.contains(r#"<p class="notice" role="status">The comment is added.</p>"#),
        "{page}"
    );
    // without svs:run_manage there are no forms
    assert!(
        !page.contains("<form method=\"post\" action=\"/svs"),
        "{page}"
    );
    // a link that isn't http or https isn't one
    let unsafe_link = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(
            tabs(false),
            &data(false, false, Some("javascript:alert(1)")),
        ),
    });
    assert!(!unsafe_link.contains("Search the logs"), "{unsafe_link}");

    // a manager decides, and changes only their own comment
    let managed = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(tabs(false), &data(true, false, None)),
    });
    // one form a row: a decision that keeps its reason has the Why field beside its buttons, and
    // undoing one has none
    const WHY: &str =
        r#"<input type="text" name="reason" maxlength="4096" placeholder="why" aria-label="Why">"#;
    let row_form = |signature: &str, why: bool, decisions: &[(&str, &str)]| {
        let buttons: String = decisions
            .iter()
            .map(|(decision, text)| {
                format!(
                    r#"<button type="submit" name="decision" value="{decision}">{text}</button>"#
                )
            })
            .collect();
        format!(
            r#"<form method="post" action="/svs/runs/00000000-0000-0000-0000-00000000005b/decide" class="inline"><input type="hidden" name="signature" value="{signature}">{}{buttons}</form>"#,
            if why { WHY } else { "" }
        )
    };
    for (signature, why, decisions) in [
        (
            "sig-candidate",
            true,
            vec![
                ("expected", "Expect"),
                ("rejected", "Reject"),
                ("ignore", "Ignore for this test"),
            ],
        ),
        ("sig-hit", false, vec![("undecide", "Undecide")]),
        ("sig-suppressed", false, vec![("undecide", "Undecide")]),
        (
            "sig-ignored",
            false,
            vec![("unignore", "Stop ignoring for this test")],
        ),
    ] {
        assert!(
            managed.contains(&row_form(signature, why, &decisions)),
            "{signature}: {managed}"
        );
    }
    assert_eq!(
        managed.matches(WHY).count(),
        1,
        "only the candidate's decisions keep a reason: {managed}"
    );
    assert!(
        !managed.contains("ignore_globally") && !managed.contains(r#"value="sig-left""#),
        "{managed}"
    );
    assert!(
        managed.contains(r#"<form method="post" action="/svs/runs/00000000-0000-0000-0000-00000000005b/comments/1">"#)
            && !managed.contains("/comments/2\""),
        "{managed}"
    );
    assert!(
        managed.contains(r#"<form method="post" action="/svs/runs/00000000-0000-0000-0000-00000000005b/comments">"#)
            && managed.contains(", changed 2023-11-14 22:18:20 UTC"),
        "{managed}"
    );
    // an admin ignores, and stops ignoring, for every test
    let admin = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(tabs(true), &data(true, true, None)),
    });
    assert!(
        admin.contains(&row_form(
            "sig-candidate",
            true,
            &[
                ("expected", "Expect"),
                ("rejected", "Reject"),
                ("ignore", "Ignore for this test"),
                ("ignore_globally", "Ignore for every test"),
            ],
        )) && admin.contains(&row_form(
            "sig-ignored",
            false,
            &[
                ("unignore", "Stop ignoring for this test"),
                ("unignore_globally", "Stop ignoring for every test"),
            ],
        )),
        "{admin}"
    );
    // nobody's alerts were captured from: a run with no alerts has no link to the samples
    assert!(!admin.contains("files captured from"), "{admin}");

    // the test hosts, and a host's form
    let hosts_tab = || Tabs {
        open: "test_hosts",
        admin: true,
    };
    let host = fixture_host();
    let hosts = drawn_safely(&HostsPage {
        layout: layout(),
        view: hosts_view(
            hosts_tab(),
            std::slice::from_ref(&host),
            Some("c1"),
            Some("c2"),
            Some("The test host is added.".to_owned()),
        ),
    });
    assert!(
        hosts.contains(r#"<a href="/svs/test-hosts/7">win10-01</a>"#)
            && hosts.contains("<td class=\"qa-text\">svc_art, other</td>")
            && hosts.contains(r#"<a href="/svs/test-hosts?cursor=c2" rel="next">Next</a>"#)
            && hosts
                .contains(r#"<form method="post" action="/svs/test-hosts" class="detection-add">"#)
            && hosts.contains(r#"<a href="/svs/test-hosts" aria-current="page">Test hosts</a>"#),
        "{hosts}"
    );
    assert!(!hosts.contains(r#"name="seen""#), "{hosts}");
    let edit = drawn_safely(&HostPage {
        layout: layout(),
        view: host_view(hosts_tab(), &host),
    });
    assert!(
        edit.contains(r#"<form method="post" action="/svs/test-hosts/7" class="detection-add">"#)
            && edit.contains(
                r#"<input type="hidden" name="seen" value="2023-11-14T22:13:20.000000Z">"#
            )
            && edit.contains(r#"<option value="linux" selected>linux</option>"#)
            && edit.contains(r#"<option value="windows">windows</option>"#)
            && edit.contains(r#"name="usernames" value="svc_art, other""#)
            && edit.contains(r#"<form method="post" action="/svs/test-hosts/7/delete">"#),
        "{edit}"
    );
}

fn fixture_run_alert(n: u128, title: &str, confidence: Option<&str>) -> ace_service::RunAlert {
    let id = uuid::Uuid::from_u128(n);
    let run = uuid::Uuid::from_u128(0x5b);
    let attribution = |removed: bool| ace_service::RunAttribution {
        id: 1,
        run,
        alert: id,
        detection: 7,
        signature_uuid: Some("sig".to_owned()),
        signature_family: Some("hunt".to_owned()),
        confidence: match confidence {
            Some("context") => ace_service::AttributionConfidence::Context,
            _ => ace_service::AttributionConfidence::Marker,
        },
        late: true,
        event_time: Some(svs_at()),
        cleanup: false,
        event_time_source: Some("event".to_owned()),
        fallback_time: false,
        source: "router".to_owned(),
        scan_point: None,
        actor: Some(svs_actor()),
        created_at: svs_at(),
        removed_at: removed.then(svs_at),
        removed_by: removed.then(svs_actor),
        removal_reason: removed.then(|| HOSTILE.to_owned()),
        kept_at: None,
        kept_by: None,
        updated_at: svs_at(),
    };
    let held = confidence.is_some();
    ace_service::RunAlert {
        alert: AlertSummary {
            tags: vec!["svs_test".to_owned()],
            svs: held.then(|| ace_service::AlertSvsStatus {
                status: if confidence == Some("context") {
                    ace_service::SvsStatus::TestContext
                } else {
                    ace_service::SvsStatus::Test
                },
                runs: vec![run],
            }),
            ..summary(id, title)
        },
        first_attribution: 1,
        holds: held,
        confidence: held.then_some(match confidence {
            Some("context") => ace_service::AttributionConfidence::Context,
            _ => ace_service::AttributionConfidence::Marker,
        }),
        late: held,
        cleanup: false,
        fallback_time: false,
        manual: false,
        kept: false,
        undecided_context: confidence == Some("context"),
        detections: vec![ace_service::RunAlertDetection {
            detection: 7,
            description: HOSTILE.to_owned(),
            signature_uuid: Some("sig".to_owned()),
            signature_family: Some("hunt".to_owned()),
            attribution: Some(attribution(!held)),
        }],
    }
}

/// Batch 7b's views, called directly: a run's alerts with how the run holds each and the association
/// forms, its review with what stands in the way, what a person may do to it, the page a bulk action
/// answers with, the alert page's SVS banner and the alert list's marks, each with hostile text escaped
/// and nothing inline, and no form for a viewer who may not use it.
#[test]
fn the_svs_review_views_draw_alerts_a_review_and_the_banner() {
    use ace_gui::svs::{ActedPage, acted_view};
    use ace_gui::svs_alert::SvsBanner;
    let layout = || Layout::new("n", Theme::default(), Some("analyst".to_owned()), "/svs");
    let tabs = || Tabs {
        open: "runs",
        admin: false,
    };
    let row = fixture_run_row();
    let alerts = [
        fixture_run_alert(0xa1, HOSTILE, Some("marker")),
        fixture_run_alert(0xa2, "by context", Some("context")),
        fixture_run_alert(0xa3, "let go", None),
    ];
    let blockers = ace_service::ReviewBlockers {
        stale: true,
        candidates: vec!["sig-a".to_owned(), "sig-b".to_owned()],
        context_alerts: vec![uuid::Uuid::from_u128(0xa2)],
    };
    let history = RunHistory {
        runs: Vec::new(),
        signatures: Vec::new(),
    };
    let data = |manage: bool, blockers: Option<&'static ace_service::ReviewBlockers>| RunPageData {
        row: &row,
        launcher_output: None,
        log_search: None,
        results: &[],
        result_stale: false,
        computed_at: None,
        history: &history,
        ignores: &[],
        comments: &[],
        events: &[],
        alerts: &alerts,
        more_alerts: true,
        blockers,
        viewer: Some("analyst"),
        manage,
        admin: false,
        samples: true,
        notice: None,
    };
    let blockers: &'static ace_service::ReviewBlockers = Box::leak(Box::new(blockers));
    let href = "/svs/runs/00000000-0000-0000-0000-00000000005b";

    // a reader: the alerts and what a review waits for, with no forms
    let read = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(tabs(), &data(false, Some(blockers))),
    });
    assert!(
        read.contains(&format!(
            r#"<a href="/alerts/00000000-0000-0000-0000-0000000000a1">{HOSTILE_ESCAPED}</a>"#
        )),
        "{read}"
    );
    assert!(
        read.contains(r#"<span class="badge svs-status">test</span>"#)
            && read.contains(r#"<span class="badge svs-status">test?</span>"#)
            && read.contains(r#"<td>marker <span class="muted">late</span></td>"#)
            && read.contains(r#"<td>context <span class="muted">late, undecided</span></td>"#)
            && read.contains("<td>1 of 1</td>")
            && read.contains("<td>0 of 1</td>"),
        "{read}"
    );
    // why it was let go, as text
    assert!(
        read.contains(&format!(
            r#"<td>no longer held <span class="muted qa-text">{HOSTILE_ESCAPED}</span></td>"#
        )),
        "{read}"
    );
    assert!(
        read.contains(&format!(
            r#"<a href="/api/svs/v1/runs/{}/alerts/export/ndjson">NDJSON</a> · the page shows the first of them"#,
            row.run.uuid
        )),
        "{read}"
    );
    // ace3's link to the files captured from the run's alerts: the samples page, narrowed to them
    let captured = ace_gui::svs::captured_files_href(
        &alerts
            .iter()
            .map(|alert| alert.alert.id)
            .collect::<Vec<_>>(),
    )
    .expect("a link");
    assert!(
        captured.starts_with("/signatures/samples?f=alert%3A00000000-0000-0000-0000-0000000000a1"),
        "{captured}"
    );
    assert!(
        read.contains(&format!(
            r#" · <a href="{captured}" title="What the run's alerts captured for other rules: did this rule's target reach ACE?">files captured from this run's alerts</a></p>"#
        )),
        "{read}"
    );
    let (decoded, _) = ace_service::filters::decode(
        FilterScreen::SvsSamples,
        &serde_urlencoded::from_str::<Vec<(String, String)>>(
            captured.trim_start_matches("/signatures/samples?"),
        )
        .expect("pairs")
        .into_iter()
        .map(|(_, f)| f)
        .collect::<Vec<_>>(),
        true,
    )
    .expect("the samples screen reads it");
    assert_eq!(decoded.len(), 1);
    assert_eq!(
        (decoded[0].name.as_str(), decoded[0].values.len()),
        ("Alert", alerts.len())
    );
    // a run with more alerts than a filter holds links the first of them, and one with none has no link
    let many: Vec<uuid::Uuid> = (0..100).map(uuid::Uuid::from_u128).collect();
    let capped = ace_gui::svs::captured_files_href(&many).expect("a link");
    assert_eq!(
        capped.matches("00000000-0000-0000-0000-").count(),
        ace_gui::svs::MAX_CAPTURE_LINK_ALERTS
    );
    assert_eq!(ace_gui::svs::captured_files_href(&[]), None);
    // without signature:read the samples page isn't theirs to open
    let no_samples = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(
            tabs(),
            &RunPageData {
                samples: false,
                ..data(false, None)
            },
        ),
    });
    assert!(!no_samples.contains("files captured from"), "{no_samples}");
    assert!(
        read.contains("<li>Its result is being recomputed, which takes at most a minute.</li>")
            && read.contains("<li>2 candidate signature(s) are undecided: expect, reject or ignore each in the result.</li>")
            && read.contains("<li>1 context-only alert(s) are neither kept nor marked not a test.</li>"),
        "{read}"
    );
    assert!(
        !read.contains("<form method=\"post\" action=\"/svs"),
        "{read}"
    );

    // a manager: the review, the alerts' forms, the association form, and what they may do to the run
    let managed = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(tabs(), &data(true, Some(blockers))),
    });
    // someone else owns it (the fixture's owner is hostile text): the review takes it only when told to
    assert!(
        managed.contains(&format!(
            r#"<form method="post" action="{href}/review" class="review">"#
        )) && managed.contains(&format!(
            r#"<label><input type="checkbox" name="take_from" value="{HOSTILE_ESCAPED}"> Take the run from <b>{HOSTILE_ESCAPED}</b>, who owns it</label>"#
        )) && managed.contains(">Review</button>"),
        "{managed}"
    );
    let buttons = |alert: &str, actions: &[(&str, &str)]| {
        let buttons: String = actions
            .iter()
            .map(|(value, label)| {
                format!(r#"<button type="submit" name="action" value="{value}">{label}</button>"#)
            })
            .collect();
        format!(
            r#"<form method="post" action="{href}/alerts" class="inline"><input type="hidden" name="alert" value="{alert}"><input type="text" name="reason" maxlength="512" placeholder="why" aria-label="Why">{buttons}</form>"#
        )
    };
    let compact: String = managed.lines().map(str::trim).collect::<Vec<_>>().join("");
    for (alert, actions) in [
        (
            "00000000-0000-0000-0000-0000000000a1",
            &[("disassociate", "Disassociate")][..],
        ),
        (
            "00000000-0000-0000-0000-0000000000a2",
            &[
                ("keep", "Keep"),
                ("not_a_test", "Not a test"),
                ("disassociate", "Disassociate"),
            ][..],
        ),
        (
            "00000000-0000-0000-0000-0000000000a3",
            &[("associate", "Associate again")][..],
        ),
    ] {
        assert!(
            compact.contains(&buttons(alert, actions)),
            "{alert}: {compact}"
        );
    }
    assert!(
        compact.contains(&format!(
            r#"<form method="post" action="{href}/alerts" class="associate"><input type="hidden" name="action" value="associate">"#
        )),
        "{compact}"
    );
    // an ended run someone else owns: take it, or close it, with why
    assert!(
        compact.contains(&format!(
            r#"<form method="post" action="/svs/runs/bulk" class="run-actions"><input type="hidden" name="run" value="{}"><input type="hidden" name="back" value="{href}"><label for="act-reason">Why</label><input type="text" id="act-reason" name="reason" maxlength="4096"><button type="submit" name="action" value="take">Take</button><button type="submit" name="action" value="close">Close</button></form>"#,
            row.run.uuid
        )),
        "{compact}"
    );
    // a run that can't be reviewed has no review at all
    let started = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(tabs(), &data(true, None)),
    });
    assert!(!started.contains(r#"id="review""#), "{started}");
    // nothing in the way
    let clear: &'static ace_service::ReviewBlockers =
        Box::leak(Box::new(ace_service::ReviewBlockers::default()));
    let ready = drawn_safely(&RunPage {
        layout: layout(),
        view: run_view(tabs(), &data(true, Some(clear))),
    });
    assert!(
        ready.contains("Nothing stands in the way of a review."),
        "{ready}"
    );

    // the runs list's bulk form, for a manager only
    let share = SuppressionShare {
        missing: 0,
        possibly_suppressed: 0,
        reviewed_runs: 0,
        first_reviewed_at: None,
        trigger_reached: false,
    };
    let filters = vec!["state:ended".to_owned()];
    let list = |manage: bool| {
        drawn_safely(&RunsPage {
            quick: Default::default(),
            layout: layout(),
            view: runs_view(
                tabs(),
                &RunQuery::default(),
                &filters,
                1,
                &share,
                std::slice::from_ref(&row),
                Some("c1"),
                None,
                manage,
                Some("Done.".to_owned()),
            ),
        })
    };
    let bulk = list(true);
    assert!(
        bulk.contains(&format!(
            r#"<input type="checkbox" form="bulk" name="run" value="{}" aria-label="Tick this run">"#,
            row.run.uuid
        )) && bulk.contains(r#"<form method="post" action="/svs/runs/bulk" id="bulk" class="bulk">"#)
            && bulk.contains(
                r#"<input type="hidden" name="back" value="/svs/runs?f=state%3Aended&#38;cursor=c1">"#
            )
            && bulk.contains(r#"<button type="submit" name="action" value="end">End now</button>"#)
            && bulk.contains(r#"<p class="notice" role="status">Done.</p>"#),
        "{bulk}"
    );
    let plain = list(false);
    assert!(
        !plain.contains("action=\"/svs/runs/bulk\"") && !plain.contains("type=\"checkbox\""),
        "{plain}"
    );

    // what a bulk action answers with when not every run was done
    let (done, owned, wrong, gone) = (
        uuid::Uuid::from_u128(1),
        uuid::Uuid::from_u128(2),
        uuid::Uuid::from_u128(3),
        uuid::Uuid::from_u128(4),
    );
    let result = ace_service::BulkResult {
        done: vec![done],
        left_alone: [(owned, "bob".to_owned())].into_iter().collect(),
        conflicts: [(wrong, HOSTILE.to_owned())].into_iter().collect(),
        unknown: vec![gone],
    };
    let acted = drawn_safely(&ActedPage {
        layout: layout(),
        view: acted_view(
            tabs(),
            "close",
            Some(HOSTILE),
            "/svs/runs?f=state%3Aended",
            &result,
        ),
    });
    let acted: String = acted.lines().map(str::trim).collect::<Vec<_>>().join("");
    assert!(
        acted.contains("<h3>Done (1)</h3>")
            && acted.contains(&format!(r#"<a href="{}"><code>{done}</code></a>"#, run_href(done)))
            && acted.contains("<h3>Left alone: someone else owns them (1)</h3>")
            && acted.contains(&format!(
                r#"<input type="hidden" name="run" value="{owned}"><input type="hidden" name="take" value="{owned}=bob">"#
            ))
            && acted.contains(r#"<input type="hidden" name="action" value="close">"#)
            && acted.contains(&format!(
                r#"<input type="hidden" name="reason" value="{HOSTILE_ESCAPED}">"#
            ))
            && acted.contains("<button type=\"submit\">Take them from their owners: Close</button>")
            && acted.contains(&format!(
                r#"<code>{wrong}</code></a>: <span class="qa-text">{HOSTILE_ESCAPED}</span>"#
            ))
            && acted.contains(&format!("<li><code>{gone}</code></li>")),
        "{acted}"
    );

    // the alert page's banner
    let (tree, comments) = fixture_tree();
    let run_ref = |state| ace_service::RunRef {
        uuid: uuid::Uuid::from_u128(0x5b),
        state,
        test_guid: uuid::Uuid::from_u128(0x7e57),
        test_name: Some(HOSTILE.to_owned()),
    };
    let view = ace_service::AlertSvsView {
        status: ace_service::SvsStatus::TestContext,
        runs: vec![run_ref(ace_service::RunState::Started)],
        detections: std::collections::BTreeMap::new(),
        mismatches: vec![
            ace_service::MarkerMismatch {
                marker: HOSTILE.to_owned(),
                result: HOSTILE.to_owned(),
                run: Some(run_ref(ace_service::RunState::Closed)),
            },
            ace_service::MarkerMismatch {
                marker: "svs-bbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
                result: "unknown".to_owned(),
                run: None,
            },
        ],
    };
    let tags = vec!["svs_test".to_owned(), HOSTILE.to_owned()];
    let alert = tree.alert.summary.id;
    let page_with = |banner: Option<SvsBanner>| {
        let page = AlertPage::new(
            Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
            &tree,
            &comments,
            &ObservableActions::empty(),
            &std::collections::BTreeMap::new(),
        )
        .expect("a page")
        .with_svs(banner)
        .render()
        .expect("renders");
        assert!(
            !page.contains("<script>alert") && !page.contains("<img"),
            "{page}"
        );
        page.lines().map(str::trim).collect::<Vec<_>>().join("")
    };
    // an analyst who may open runs and change alerts
    let full = page_with(SvsBanner::new(alert, Some(&view), &tags, true, true));
    assert!(
        full.contains(&format!(
            r#"<details class="section svs-banner" id="svs" data-section-id="svs"><summary>SVS <span class="badge svs-status">test?</span> <span class="badge tag">svs_test</span> <span class="badge tag">{HOSTILE_ESCAPED}</span> <span class="hint">"#
        )),
        "{full}"
    );
    assert!(
        full.contains("<p>Probably a test alert: every detection is attributed to an SVS test run by its host and time alone. Keep it or mark it not a test.</p>")
            && full.contains(&format!(
                r#"<li>Test run <a href="{href}"><code>00000000-0000-0000-0000-00000000005b</code></a> of <span class="qa-text">{HOSTILE_ESCAPED}</span>, started</li>"#
            ))
            && full.contains(&format!(
                r#"<li>Marker <code>{HOSTILE_ESCAPED}</code>: <span class="qa-text">{HOSTILE_ESCAPED}</span>; it belongs to test run <a href="{href}">"#
            ))
            && full.contains("<span class=\"qa-text\">unknown</span>; no run has it</li>"),
        "{full}"
    );
    assert!(
        full.contains(&format!(
            r#"<form method="post" action="/alerts/{alert}/svs" class="inline">"#
        )) && full.contains(r#"<button type="submit" name="action" value="disassociate""#)
            && full.contains(r#"<button type="submit" name="action" value="not_a_test""#),
        "{full}"
    );
    // a viewer who may do neither: no links to runs, and no form
    let bare = page_with(SvsBanner::new(alert, Some(&view), &tags, false, false));
    assert!(
        bare.contains("<li>Test run <code>00000000-0000-0000-0000-00000000005b</code> of")
            && !bare.contains("/svs/runs/")
            && !bare.contains("/svs\" class=\"inline\""),
        "{bare}"
    );
    // a marker's alert isn't offered not a test, and a mismatch has no runs to let go of
    let marked = AlertSvsViewOf(ace_service::SvsStatus::Test, view.runs.clone());
    let marked = page_with(SvsBanner::new(alert, Some(&marked.view()), &[], true, true));
    assert!(
        marked.contains(r#"value="disassociate""#) && !marked.contains(r#"value="not_a_test""#),
        "{marked}"
    );
    let mismatch = AlertSvsViewOf(ace_service::SvsStatus::Mismatch, Vec::new());
    let mismatch = page_with(SvsBanner::new(
        alert,
        Some(&mismatch.view()),
        &[],
        true,
        true,
    ));
    assert!(
        mismatch.contains(r#"<span class="badge svs-status">mismatch</span>"#)
            && !mismatch.contains("/svs\" class=\"inline\""),
        "{mismatch}"
    );
    // only a tag: the banner says so; nothing at all: no banner
    let tagged = page_with(SvsBanner::new(
        alert,
        None,
        &["svs:maintenance".to_owned()],
        true,
        true,
    ));
    assert!(
        tagged.contains(r#"<summary>SVS <span class="badge tag">svs:maintenance</span> <span class="hint">tagged by the core</span></summary>"#)
            && !tagged.contains("svs-status"),
        "{tagged}"
    );
    assert_eq!(SvsBanner::new(alert, None, &[], true, true), None);
    assert!(!page_with(None).contains("svs-banner"));

    // the alert list: the status beside the description, leading to the run, and the root's tags
    let (one, two) = (uuid::Uuid::from_u128(1), uuid::Uuid::from_u128(2));
    let page = ListedPage {
        alerts: vec![
            AlertSummary {
                tags: vec![HOSTILE.to_owned()],
                svs: Some(ace_service::AlertSvsStatus {
                    status: ace_service::SvsStatus::Test,
                    runs: vec![uuid::Uuid::from_u128(0x5b), uuid::Uuid::from_u128(0x5c)],
                }),
                ..fixture_summary(one, "a test alert", None)
            },
            AlertSummary {
                svs: Some(ace_service::AlertSvsStatus {
                    status: ace_service::SvsStatus::Mismatch,
                    runs: Vec::new(),
                }),
                ..fixture_summary(two, "a mismatch", None)
            },
        ],
        next: None,
        total: 2,
    };
    let columns = ace_service::PreferenceKey::ManageColumns
        .parse(serde_json::json!({"order": ["description"], "hidden": []}))
        .expect("a value");
    let ace_service::PreferenceValue::ManageColumns(columns) = columns else {
        panic!("manage_columns");
    };
    let view = list_view(
        &page,
        &ListQuery::default(),
        &columns,
        &[],
        &std::collections::HashMap::new(),
        chrono_tz::Tz::UTC,
        Vec::new(),
        None,
        &ace_service::Dispositions::ace3(),
        None,
    );
    let html = AlertListFragment {
        list: view.list.clone(),
    }
    .render()
    .expect("renders");
    assert!(
        html.contains(&format!(
            r#"<a href="/alerts/{one}">a test alert</a> <a href="{href}" class="badge svs-status" title="A test alert: every detection is attributed to an SVS test run, at least one by its marker.">test</a> <span class="badge tag">{HOSTILE_ESCAPED}</span></td>"#
        )),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            r#"<a href="/alerts/{two}">a mismatch</a> <span class="badge svs-status" title="It holds an SVS test marker that doesn&#39;t agree with its run: it stays with analysts.">mismatch</span></td>"#
        )),
        "{html}"
    );
    assert!(
        !html.contains("<script>alert") && !html.contains("<img"),
        "{html}"
    );
}

/// An `AlertSvsView` of a status and its runs, with nothing else.
struct AlertSvsViewOf(ace_service::SvsStatus, Vec<ace_service::RunRef>);

impl AlertSvsViewOf {
    fn view(&self) -> ace_service::AlertSvsView {
        ace_service::AlertSvsView {
            status: self.0,
            runs: self.1.clone(),
            detections: std::collections::BTreeMap::new(),
            mismatches: Vec::new(),
        }
    }
}

/// An alert in the GUI's database with one detection, attributed to the run by `confidence` when given.
async fn gui_run_alert(
    stack: &Stack,
    run: uuid::Uuid,
    title: &str,
    signature: Option<&str>,
    confidence: Option<&str>,
) -> uuid::Uuid {
    let db = stack.test_db.db();
    let alert = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO analysis.roots (id, analysis_mode, description, event_time_source, alerted_at, tags)
         VALUES ($1, 'correlation', $2, 'unset', now(),
                 CASE WHEN $3 THEN '{svs_test}'::text[] ELSE '{}' END)",
    )
    .bind(alert)
    .bind(title)
    .bind(confidence.is_some())
    .execute(db.pool())
    .await
    .expect("an alert");
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, description, signature_uuid, signature_family)
         VALUES ($1, 'a detection', $2, 'hunt')",
    )
    .bind(alert)
    .bind(signature)
    .execute(db.pool())
    .await
    .expect("a detection");
    if let Some(confidence) = confidence {
        sqlx::query(
            "INSERT INTO svs.attributions
                 (run_id, root_id, detection_id, confidence, source, actor, event_time,
                  event_time_source)
             SELECT (SELECT id FROM svs.runs WHERE uuid = $1), d.root_id, d.id,
                    $3::svs.attribution_confidence, 'router',
                    '{\"kind\": \"internal\", \"id\": \"svs\"}', now(), 'insert_time'
             FROM analysis.detections d WHERE d.root_id = $2",
        )
        .bind(run)
        .bind(alert)
        .bind(confidence)
        .execute(db.pool())
        .await
        .expect("an attribution");
    }
    alert
}

/// Batch 7b's pages through the server: a reader sees a run's alerts and what its review waits for, with
/// no forms, and the alert page's banner and the list's status; `svs:run_manage` adds the association
/// forms, the review and a person's actions, whose posts keep, associate, review and take a run from its
/// owner only when told to; `alert:write` adds the banner's form, which gives the alert back; each post
/// is refused without its permission and from another site, and each write has its audit row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_svs_review_pages_need_run_manage_and_the_banner_alert_write() {
    let stack = stack_of_db(Catalog::new(vec![]), |service, _| {
        Gui::new(service, Transport::Plain)
    })
    .await;
    let db = stack.test_db.db();
    let alice = user(&stack, "alice").await;
    let bob = user(&stack, "bob").await;
    let boss = user(&stack, "boss").await;
    for minor in ["admin", "run_register"] {
        grant_to(&stack, &boss, "svs", minor).await;
    }
    // an ended run: its test's name and its launcher are hostile text
    let run = gui_run(&stack, &boss).await;
    let page_of = run_href(run);
    let rule = "33333333-cccc-4ccc-8ccc-333333333333";
    let marked = gui_run_alert(&stack, run, HOSTILE, Some(rule), Some("marker")).await;
    let context = gui_run_alert(&stack, run, "by context", None, Some("context")).await;
    let free = gui_run_alert(&stack, run, "nobody's", None, None).await;
    // a started run that bob owns
    stack
        .service
        .create_test_host(&boss, &ace_service::HostFields::new("gui-host-02"))
        .await
        .expect("a test host");
    let bobs = stack
        .service
        .register_svs_run(
            &boss,
            &ace_service::Registration {
                test_guid: uuid::Uuid::from_u128(0x7e57).to_string(),
                targets: vec![ace_service::TargetSpec::new("gui-host-02", None)],
                launcher: "art".to_owned(),
                batch_id: None,
                extra: serde_json::json!({}),
            },
            chrono::Utc::now(),
        )
        .await
        .expect("registers")
        .uuid;
    stack
        .service
        .start_svs_run(&boss, bobs, chrono::Utc::now())
        .await
        .expect("starts");
    sqlx::query(
        "UPDATE svs.runs SET owner_id = (SELECT id FROM service.users WHERE username = 'bob')
         WHERE uuid = $1",
    )
    .bind(bobs)
    .execute(db.pool())
    .await
    .expect("gives it to bob");
    let state_of = async |run: uuid::Uuid| -> (String, Option<String>) {
        sqlx::query_as(
            "SELECT r.state::text, u.username::text FROM svs.runs r
             LEFT JOIN service.users u ON u.id = r.owner_id WHERE r.uuid = $1",
        )
        .bind(run)
        .fetch_one(db.pool())
        .await
        .expect("the run")
    };
    let disposition_of = async |alert: uuid::Uuid| -> Option<String> {
        sqlx::query_scalar("SELECT disposition FROM analysis.roots WHERE id = $1")
            .bind(alert)
            .fetch_one(db.pool())
            .await
            .expect("the alert")
    };

    let session = session_of(&stack, "alice").await;
    let get = |path: String| stack.get(&path).header("cookie", cookie(&session)).send();
    let post = |path: String, form: Vec<(&'static str, String)>| {
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        stack
            .post(&path, &form)
            .header("cookie", cookie(&session))
            .send()
    };
    let text = async |path: String| -> String {
        let page = get(path.clone()).await.expect("answered");
        assert_eq!(page.status(), StatusCode::OK, "{path}");
        page.text().await.expect("a page")
    };
    let bulk = |action: &'static str, run: uuid::Uuid, more: Vec<(&'static str, String)>| {
        let mut form = vec![("action", action.to_owned()), ("run", run.to_string())];
        form.extend(more);
        post("/svs/runs/bulk".to_owned(), form)
    };
    let associate = |action: &'static str, alert: String| {
        post(
            format!("{page_of}/alerts"),
            vec![("action", action.to_owned()), ("alert", alert)],
        )
    };
    let release = |alert: uuid::Uuid, action: &'static str| {
        post(
            format!("/alerts/{alert}/svs"),
            vec![("action", action.to_owned()), ("reason", "mine".to_owned())],
        )
    };
    let writes = || {
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM service.audit
             WHERE action LIKE '%svs%' OR action IN ('change_svs_association', 'release_alert_from_svs')",
        )
    };

    // signed out: the posts go to the login
    for path in [
        "/svs/runs/bulk".to_owned(),
        format!("{page_of}/review"),
        format!("{page_of}/alerts"),
        format!("/alerts/{marked}/svs"),
    ] {
        let refused = stack.post(&path, &[]).send().await.expect("answered");
        assert_eq!(refused.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(location(&refused).starts_with("/login"), "{path}");
    }
    // signed in, holding nothing: each post is refused
    for refused in [
        bulk("take", run, vec![]).await,
        post(format!("{page_of}/review"), vec![]).await,
        associate("keep", context.to_string()).await,
        release(marked, "disassociate").await,
    ] {
        assert_eq!(refused.expect("answered").status(), StatusCode::FORBIDDEN);
    }

    // svs:run_read and alert:read: the run's alerts and its review's blockers, with no forms
    grant_to(&stack, &alice, "svs", "run_read").await;
    grant_to(&stack, &alice, "alert", "read").await;
    let before = writes().await;
    let page = text(page_of.clone()).await;
    assert!(
        page.contains(&format!(
            r#"<a href="/alerts/{marked}">{HOSTILE_ESCAPED}</a>"#
        )) && page.contains(r#"<span class="badge svs-status">test</span>"#)
            && page.contains(r#"<span class="badge svs-status">test?</span>"#)
            && page.contains(r#"<h3 id="review">Review</h3>"#)
            && page.contains("1 context-only alert(s) are neither kept nor marked not a test.")
            && !page.contains("<script>alert")
            && !page.contains("<form method=\"post\" action=\"/svs"),
        "{page}"
    );
    // the alert's banner, with its run a link and its tag, and no form without alert:write
    let banner = text(format!("/alerts/{marked}")).await;
    assert!(
        banner.contains(r#"<details class="section svs-banner" id="svs" data-section-id="svs">"#)
            && banner.contains(r#"<span class="badge svs-status">test</span>"#)
            && banner.contains(r#"<span class="badge tag">svs_test</span>"#)
            && banner.contains(&format!(r#"<a href="{page_of}"><code>{run}</code></a>"#))
            && banner.contains(HOSTILE_ESCAPED)
            && !banner.contains("<script>alert")
            && !banner.contains(&format!("/alerts/{marked}/svs")),
        "{banner}"
    );
    assert!(
        !text(format!("/alerts/{free}")).await.contains("svs-banner"),
        "an alert SVS never touched has no banner"
    );
    // the alert list: the status, leading to the run, and the tag
    let list = text("/".to_owned()).await;
    assert!(
        list.contains(&format!(
            r#"<a href="{page_of}" class="badge svs-status" title="A test alert: every detection is attributed to an SVS test run, at least one by its marker.">test</a> <span class="badge tag">svs_test</span>"#
        )) && list.contains(r#"class="badge svs-status" title="Probably a test alert"#),
        "{list}"
    );
    // a reader's posts are the service's refusals, and write nothing
    for refused in [
        bulk("take", run, vec![]).await,
        post(format!("{page_of}/review"), vec![]).await,
        associate("keep", context.to_string()).await,
        release(marked, "disassociate").await,
    ] {
        assert_eq!(refused.expect("answered").status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(writes().await, before);

    // svs:run_manage: the forms
    grant_to(&stack, &alice, "svs", "run_manage").await;
    let page = text(page_of.clone()).await;
    assert!(
        page.contains(&format!(
            r#"<form method="post" action="{page_of}/review" class="review">"#
        )) && page.contains(&format!(
            r#"<form method="post" action="{page_of}/alerts" class="associate">"#
        )) && page.contains(r#"<button type="submit" name="action" value="keep">Keep</button>"#)
            && page.contains(r#"<button type="submit" name="action" value="close">Close</button>"#)
            && !page.contains("<script>alert"),
        "{page}"
    );
    // a review that something blocks is refused, and says what
    let blocked = post(format!("{page_of}/review"), vec![])
        .await
        .expect("answered");
    assert_eq!(blocked.status(), StatusCode::CONFLICT);
    assert!(
        blocked
            .text()
            .await
            .expect("a page")
            .contains("can&#39;t be reviewed"),
    );
    assert_eq!(state_of(run).await.0, "ended");

    // the associations: keep the context alert, associate one by its id, and let it go again
    let kept = associate("keep", context.to_string())
        .await
        .expect("answered");
    assert_eq!(kept.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&kept), format!("{page_of}?done=keep"));
    assert!(
        text(location(&kept).to_owned())
            .await
            .contains("The alert is kept: it is the run&#39;s."),
    );
    let associated = associate("associate", format!(" {free} "))
        .await
        .expect("answered");
    assert_eq!(location(&associated), format!("{page_of}?done=associate"));
    let let_go = associate("disassociate", free.to_string())
        .await
        .expect("answered");
    assert_eq!(location(&let_go), format!("{page_of}?done=disassociate"));
    assert!(text(page_of.clone()).await.contains(
        r#"<button type="submit" name="action" value="associate">Associate again</button>"#
    ),);
    for (action, alert, status) in [
        ("promote", free.to_string(), StatusCode::BAD_REQUEST),
        ("associate", "nope".to_owned(), StatusCode::BAD_REQUEST),
        (
            "associate",
            uuid::Uuid::new_v4().to_string(),
            StatusCode::NOT_FOUND,
        ),
        // nothing to keep
        ("keep", free.to_string(), StatusCode::CONFLICT),
    ] {
        assert_eq!(
            associate(action, alert.clone())
                .await
                .expect("answered")
                .status(),
            status,
            "{action} {alert}"
        );
    }
    for (path, status) in [
        ("/svs/runs/nope/alerts".to_owned(), StatusCode::BAD_REQUEST),
        (
            format!("{}/alerts", run_href(uuid::Uuid::new_v4())),
            StatusCode::NOT_FOUND,
        ),
        ("/svs/runs/nope/review".to_owned(), StatusCode::BAD_REQUEST),
        (
            format!("{}/review", run_href(uuid::Uuid::new_v4())),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            post(
                path.clone(),
                vec![("action", "keep".to_owned()), ("alert", free.to_string())]
            )
            .await
            .expect("answered")
            .status(),
            status,
            "{path}"
        );
    }

    // the review, once its result is computed and its candidate decided
    let timers = Actor::Internal {
        id: ace_service::Component::new("scheduler:svs_run_timers").expect("a name"),
    };
    let recompute = async || {
        stack
            .service
            .recompute_stale_svs_results(&timers, chrono::Utc::now(), None)
            .await
            .expect("recomputes");
    };
    recompute().await;
    let decided = post(
        format!("{page_of}/decide"),
        vec![
            ("signature", rule.to_owned()),
            ("decision", "expected".to_owned()),
        ],
    )
    .await
    .expect("answered");
    assert_eq!(decided.status(), StatusCode::SEE_OTHER);
    recompute().await;
    assert!(
        text(page_of.clone())
            .await
            .contains("Nothing stands in the way of a review."),
    );
    let reviewed = post(format!("{page_of}/review"), vec![])
        .await
        .expect("answered");
    assert_eq!(reviewed.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&reviewed), format!("{page_of}?done=reviewed"));
    let after = text(location(&reviewed).to_owned()).await;
    assert!(
        after.contains("The run is reviewed: its result is signed off")
            && after.contains(r#"<span class="badge disposition-success">reviewed</span>"#)
            && after.contains(">Review again</button>")
            && after.contains("<tr><th>Reviewed by</th><td class=\"qa-text\">alice</td></tr>"),
        "{after}"
    );
    assert_eq!(
        state_of(run).await,
        ("reviewed".to_owned(), Some("alice".to_owned()))
    );
    for alert in [marked, context] {
        assert_eq!(disposition_of(alert).await.as_deref(), Some("SIMULATED"));
    }

    // a run someone else owns: left alone, on a page that says so and offers to take it
    let left = bulk("cancel", bobs, vec![("back", page_of.clone())])
        .await
        .expect("answered");
    assert_eq!(left.status(), StatusCode::OK);
    let left = left.text().await.expect("a page");
    assert!(
        left.contains("<h3>Left alone: someone else owns them (1)</h3>")
            && left.contains(&format!(
                r#"<input type="hidden" name="take" value="{bobs}=bob">"#
            ))
            && left.contains(&format!(
                r#"<input type="hidden" name="back" value="{page_of}">"#
            )),
        "{left}"
    );
    assert_eq!(
        state_of(bobs).await,
        ("started".to_owned(), Some("bob".to_owned()))
    );
    // a review of it is refused the same way, until the box is ticked
    let owned = post(format!("{}/review", run_href(bobs)), vec![])
        .await
        .expect("answered");
    assert_eq!(owned.status(), StatusCode::CONFLICT);
    // an end with no reason isn't done, and the page says why
    let refused = bulk(
        "end",
        bobs,
        vec![("take", format!("{bobs}=bob")), ("back", page_of.clone())],
    )
    .await
    .expect("answered");
    assert_eq!(refused.status(), StatusCode::OK);
    assert!(
        refused
            .text()
            .await
            .expect("a page")
            .contains("ending it early needs a reason"),
    );
    // the take was confirmed, and stands
    assert_eq!(
        state_of(bobs).await,
        ("started".to_owned(), Some("alice".to_owned()))
    );
    let ended = bulk(
        "end",
        bobs,
        vec![
            ("reason", "nothing fired".to_owned()),
            ("back", format!("{}?f=state%3Astarted", "/svs/runs")),
        ],
    )
    .await
    .expect("answered");
    assert_eq!(ended.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&ended), "/svs/runs?f=state%3Astarted&done=acted");
    assert!(
        text(location(&ended).to_owned())
            .await
            .contains(r#"<p class="notice" role="status">Done.</p>"#),
    );
    assert_eq!(state_of(bobs).await.0, "ended");
    // the runs list has the bulk form and each run's box
    let list = text("/svs/runs".to_owned()).await;
    assert!(
        list.contains(r#"<form method="post" action="/svs/runs/bulk" id="bulk" class="bulk">"#)
            && list.contains(&format!(
                r#"<input type="checkbox" form="bulk" name="run" value="{bobs}" aria-label="Tick this run">"#
            )),
        "{list}"
    );
    // a back that isn't one of the runs' pages is the runs list
    let elsewhere = bulk(
        "take",
        bobs,
        vec![("back", "//evil.example/svs/runs".to_owned())],
    )
    .await
    .expect("answered");
    assert_eq!(location(&elsewhere), "/svs/runs?done=acted");
    // a run that isn't there, and requests that aren't ones
    let gone = bulk("take", uuid::Uuid::new_v4(), vec![])
        .await
        .expect("answered");
    assert_eq!(gone.status(), StatusCode::OK);
    assert!(
        gone.text()
            .await
            .expect("a page")
            .contains("<h3>No such run (1)</h3>"),
    );
    for form in [
        vec![("action", "promote".to_owned()), ("run", bobs.to_string())],
        vec![("action", "take".to_owned())],
        vec![("action", "take".to_owned()), ("run", "nope".to_owned())],
        vec![
            ("action", "take".to_owned()),
            ("run", bobs.to_string()),
            ("take", "nope".to_owned()),
        ],
    ] {
        assert_eq!(
            post("/svs/runs/bulk".to_owned(), form.clone())
                .await
                .expect("answered")
                .status(),
            StatusCode::BAD_REQUEST,
            "{form:?}"
        );
    }

    // the banner's form needs alert:write
    let held = gui_run_alert(&stack, bobs, "held by context", None, Some("context")).await;
    assert_eq!(
        release(held, "not_a_test")
            .await
            .expect("answered")
            .status(),
        StatusCode::FORBIDDEN
    );
    grant_to(&stack, &alice, "alert", "write").await;
    let banner = text(format!("/alerts/{held}")).await;
    assert!(
        banner.contains(&format!(
            r#"<form method="post" action="/alerts/{held}/svs" class="inline">"#
        )) && banner.contains(r#"<button type="submit" name="action" value="not_a_test""#),
        "{banner}"
    );
    let released = release(held, "not_a_test").await.expect("answered");
    assert_eq!(released.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&released), format!("/alerts/{held}#svs"));
    // the reason typed with Not a test is kept, in the run's event and the audit row; the attribution's
    // own removal reason stays ace3's fixed text
    let event: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM svs.run_events
         WHERE kind = 'disassociated' AND details ->> 'alert_uuid' = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(held.to_string())
    .fetch_one(db.pool())
    .await
    .expect("the event");
    assert_eq!(
        (&event["reason"], &event["not_a_test"]),
        (&serde_json::json!("mine"), &serde_json::json!(true))
    );
    let audited: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM service.audit
         WHERE action = 'release_alert_from_svs' AND target_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(held.to_string())
    .fetch_one(db.pool())
    .await
    .expect("the audit row");
    assert_eq!(
        (&audited["action"], &audited["reason"]),
        (&serde_json::json!("not_a_test"), &serde_json::json!("mine"))
    );
    let removal: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT DISTINCT removal_reason FROM svs.attributions WHERE root_id = $1",
    )
    .bind(held)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    assert_eq!(removal, [Some("not a test".to_owned())]);
    let attributed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM svs.attributions WHERE root_id = $1 AND removed_at IS NULL",
    )
    .bind(held)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(attributed, 0);
    // a SIMULATED alert given back is open again
    let reopened = release(marked, "disassociate").await.expect("answered");
    assert_eq!(reopened.status(), StatusCode::SEE_OTHER);
    assert_eq!(disposition_of(marked).await.as_deref(), Some("OPEN"));
    for (path, action, status) in [
        (
            format!("/alerts/{held}/svs"),
            "promote",
            StatusCode::BAD_REQUEST,
        ),
        // nothing holds it any more
        (
            format!("/alerts/{held}/svs"),
            "disassociate",
            StatusCode::CONFLICT,
        ),
        (
            "/alerts/nope/svs".to_owned(),
            "disassociate",
            StatusCode::NOT_FOUND,
        ),
        (
            format!("/alerts/{}/svs", uuid::Uuid::new_v4()),
            "disassociate",
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            post(path.clone(), vec![("action", action.to_owned())])
                .await
                .expect("answered")
                .status(),
            status,
            "{path} {action}"
        );
    }

    // a post from another site's page is refused, and changes nothing
    let before = writes().await;
    for path in [
        "/svs/runs/bulk".to_owned(),
        format!("{}/review", run_href(bobs)),
        format!("{page_of}/alerts"),
        format!("/alerts/{context}/svs"),
    ] {
        let cross = stack
            .http
            .post(format!("{}{path}", stack.url))
            .header("origin", "https://evil.example")
            .header("cookie", cookie(&session))
            .form(&[
                ("action", "disassociate"),
                ("run", &bobs.to_string()),
                ("alert", &context.to_string()),
            ])
            .send()
            .await
            .expect("answered");
        assert_eq!(cross.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(writes().await, before);
    assert_eq!(state_of(bobs).await.0, "ended");

    // each write left its audit row, by alice
    let audited: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT action FROM service.audit
         WHERE actor ->> 'name' = 'alice' AND action <> 'login' ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    for action in [
        "change_svs_association",
        "end_svs_runs",
        "release_alert_from_svs",
        "review_svs_run",
        "set_svs_expectation",
    ] {
        assert!(audited.iter().any(|a| a == action), "{action}: {audited:?}");
    }
    let _ = bob;

    // Not a test from a run's page keeps the reason typed with it, as the alert's page does
    let another = gui_run_alert(&stack, run, "another by context", None, Some("context")).await;
    let marked_not = post(
        format!("{page_of}/alerts"),
        vec![
            ("action", "not_a_test".to_owned()),
            ("alert", another.to_string()),
            ("reason", " a lab rebuild ".to_owned()),
        ],
    )
    .await
    .expect("answered");
    assert_eq!(marked_not.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&marked_not), format!("{page_of}?done=not_a_test"));
    let event: serde_json::Value = sqlx::query_scalar(
        "SELECT details FROM svs.run_events
         WHERE kind = 'disassociated' AND details ->> 'alert_uuid' = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(another.to_string())
    .fetch_one(db.pool())
    .await
    .expect("the event");
    assert_eq!(
        (&event["reason"], &event["not_a_test"]),
        (
            &serde_json::json!("a lab rebuild"),
            &serde_json::json!(true)
        )
    );
}

/// The SVS pages through the server: signed out goes to the login; without `svs:run_read` each page and
/// post is 403; with it the layout's link, the runs, the batches and a run with no forms, and the errors;
/// `svs:run_manage` adds the decisions and the comments, whose posts decide once, comment, and change
/// only one's own; `svs:admin` opens the test hosts, whose form adds, changes from a fresh form only, and
/// removes; a post from another site is refused; and each write has its audit row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_svs_pages_need_run_read_then_run_manage_and_svs_admin() {
    let stack = stack_of_db(Catalog::new(vec![]), |service, _| {
        Gui::new(service, Transport::Plain)
    })
    .await;
    let alice = user(&stack, "alice").await;
    let bob = user(&stack, "bob").await;
    // whoever set the lab up: its test host and the launcher's run
    let boss = user(&stack, "boss").await;
    for minor in ["admin", "run_register"] {
        grant_to(&stack, &boss, "svs", minor).await;
    }
    let run = gui_run(&stack, &boss).await;
    let page_of = run_href(run);
    let candidate = "11111111-aaaa-4aaa-8aaa-111111111111";

    let pages = [
        "/svs".to_owned(),
        "/svs/runs".to_owned(),
        "/svs/runs/batches".to_owned(),
        page_of.clone(),
        "/svs/test-hosts".to_owned(),
    ];
    for path in &pages {
        let page = stack.get(path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(location(&page).starts_with("/login?next="), "{path}");
    }
    let session = session_of(&stack, "alice").await;
    let get = |path: String| stack.get(&path).header("cookie", cookie(&session)).send();
    let post = |path: String, form: Vec<(&'static str, String)>| {
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        stack
            .post(&path, &form)
            .header("cookie", cookie(&session))
            .send()
    };
    for path in &pages {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    let decide = |decision: &'static str| {
        post(
            format!("{page_of}/decide"),
            vec![
                ("signature", candidate.to_owned()),
                ("decision", decision.to_owned()),
            ],
        )
    };
    for refused in [
        decide("expected").await,
        post(
            format!("{page_of}/comments"),
            vec![("comment", "x".to_owned())],
        )
        .await,
        post(
            "/svs/test-hosts".to_owned(),
            vec![("hostname", "nope".to_owned())],
        )
        .await,
    ] {
        assert_eq!(refused.expect("answered").status(), StatusCode::FORBIDDEN);
    }

    // svs:run_read: the pages, with no forms
    grant_to(&stack, &alice, "svs", "run_read").await;
    // the audit rows of SVS's own writes: grants and logins have theirs too
    let svs_writes = || {
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM service.audit
             WHERE action LIKE '%svs%' OR action LIKE '%test_host%'",
        )
    };
    let audit = svs_writes().await;
    let home = get("/svs".to_owned()).await.expect("answered");
    assert_eq!(home.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&home), "/svs/runs?f=needs_attention%3Atrue");
    let list = get(location(&home).to_owned()).await.expect("answered");
    assert_eq!(list.status(), StatusCode::OK);
    let list = list.text().await.expect("a page");
    assert!(list.contains(&format!(r#"<a href="{page_of}">"#)), "{list}");
    // the layout's link, marked as the section the page is in, with the one run that needs attention
    // (batch 9)
    assert!(
        list.contains(
            r#"<a href="/svs" aria-current="page">SVS<span class="count" id="svs-nav-count" title="runs that need attention">(1)</span></a>"#
        ),
        "{list}"
    );
    assert!(
        !list.contains("<script>alert") && !list.contains(r#"href="/svs/test-hosts""#),
        "{list}"
    );
    assert!(list.contains("1 matching"), "{list}");
    let folded = get("/svs/runs?state=ended&batch=nightly".to_owned())
        .await
        .expect("answered");
    assert_eq!(folded.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&folded),
        "/svs/runs?f=state%3Aended&f=batch%3Anightly"
    );
    let none = get("/svs/runs?f=state%3Astarted".to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(none.contains("No runs."), "{none}");
    let batches = get("/svs/runs/batches".to_owned()).await.expect("answered");
    assert_eq!(batches.status(), StatusCode::OK);
    let batches = batches.text().await.expect("a page");
    assert!(
        batches.contains(r#"<a href="/svs/runs?f=batch%3Anightly">nightly</a>"#)
            && batches.contains("<td>1 ended</td>"),
        "{batches}"
    );
    let page = get(page_of.clone()).await.expect("answered");
    assert_eq!(page.status(), StatusCode::OK);
    let page = page.text().await.expect("a page");
    assert!(
        page.contains(candidate)
            && page.contains(r#"<span class="badge disposition-warning">candidate</span>"#)
            && !page.contains("<script>alert")
            && !page.contains("<form method=\"post\" action=\"/svs"),
        "{page}"
    );
    for (path, status) in [
        (
            "/svs/runs?f=state%3Afinished".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        ("/svs/runs?cursor=nope".to_owned(), StatusCode::BAD_REQUEST),
        (
            "/svs/runs/batches?cursor=nope".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        ("/svs/runs/nope".to_owned(), StatusCode::BAD_REQUEST),
        (run_href(uuid::Uuid::new_v4()), StatusCode::NOT_FOUND),
        ("/svs/test-hosts".to_owned(), StatusCode::FORBIDDEN),
        ("/svs/test-hosts/1".to_owned(), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }
    // reading writes nothing, and a reader's post is the service's refusal
    assert_eq!(
        decide("expected").await.expect("answered").status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(svs_writes().await, audit);

    // svs:run_manage: the decisions and the comments
    grant_to(&stack, &alice, "svs", "run_manage").await;
    let page = get(page_of.clone())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(&format!(
            r#"<form method="post" action="{page_of}/decide" class="inline"><input type="hidden" name="signature" value="{candidate}"><input type="text" name="reason" maxlength="4096" placeholder="why" aria-label="Why"><button type="submit" name="decision" value="expected">Expect</button>"#
        )) && !page.contains("ignore_globally"),
        "{page}"
    );
    // the form's Why reaches the decision: ace3's page asks for it, and the handler always read it
    let reasoned = post(
        format!("{page_of}/decide"),
        vec![
            ("signature", candidate.to_owned()),
            ("reason", format!("  {HOSTILE}  ")),
            ("decision", "rejected".to_owned()),
        ],
    )
    .await
    .expect("answered");
    assert_eq!(reasoned.status(), StatusCode::SEE_OTHER);
    let kept: Option<String> =
        sqlx::query_scalar("SELECT reason FROM svs.expectations WHERE signature_uuid = $1")
            .bind(candidate)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("the decision");
    assert_eq!(kept.as_deref(), Some(HOSTILE), "trimmed, and kept as typed");
    assert_eq!(
        decide("undecide").await.expect("answered").status(),
        StatusCode::SEE_OTHER
    );
    let decided = decide("expected").await.expect("answered");
    assert_eq!(decided.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&decided), format!("{page_of}?done=expected"));
    let after = get(location(&decided).to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        after.contains("The signature is expected of this test on this platform.")
            && after.contains("candidate_decision"),
        "{after}"
    );
    // the same decision from a page loaded before it: refused, not made twice
    assert_eq!(
        decide("rejected").await.expect("answered").status(),
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        decide("undecide").await.expect("answered").status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        decide("ignore").await.expect("answered").status(),
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        decide("unignore").await.expect("answered").status(),
        StatusCode::SEE_OTHER
    );
    for (decision, status) in [
        // a global ignore is svs:admin's
        ("ignore_globally", StatusCode::FORBIDDEN),
        ("promote", StatusCode::BAD_REQUEST),
        // nothing to remove
        ("undecide", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            decide(decision).await.expect("answered").status(),
            status,
            "{decision}"
        );
    }
    assert_eq!(
        post(format!("{page_of}/decide"), vec![])
            .await
            .expect("answered")
            .status(),
        StatusCode::BAD_REQUEST
    );

    let commented = post(
        format!("{page_of}/comments"),
        vec![("comment", HOSTILE.to_owned())],
    )
    .await
    .expect("answered");
    assert_eq!(location(&commented), format!("{page_of}?done=commented"));
    let comment: i64 =
        sqlx::query_scalar("SELECT id FROM svs.run_comments ORDER BY id DESC LIMIT 1")
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("the comment");
    let with_comment = get(page_of.clone())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        with_comment.contains(&format!(
            r#"<form method="post" action="{page_of}/comments/{comment}">"#
        )) && !with_comment.contains("<script>alert"),
        "{with_comment}"
    );
    assert_eq!(
        post(
            format!("{page_of}/comments"),
            vec![("comment", "  ".to_owned())]
        )
        .await
        .expect("answered")
        .status(),
        StatusCode::BAD_REQUEST
    );
    // another manager sees it with no form, and can't change it
    grant_to(&stack, &bob, "svs", "run_read").await;
    grant_to(&stack, &bob, "svs", "run_manage").await;
    let bobs = session_of(&stack, "bob").await;
    let bobs_page = stack
        .get(&page_of)
        .header("cookie", cookie(&bobs))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        !bobs_page.contains(&format!("{page_of}/comments/{comment}\"")),
        "{bobs_page}"
    );
    let theirs = stack
        .post(
            &format!("{page_of}/comments/{comment}"),
            &[("comment", "theirs")],
        )
        .header("cookie", cookie(&bobs))
        .send()
        .await
        .expect("answered");
    assert_eq!(theirs.status(), StatusCode::FORBIDDEN);
    let edited = post(
        format!("{page_of}/comments/{comment}"),
        vec![("comment", "edited".to_owned())],
    )
    .await
    .expect("answered");
    assert_eq!(location(&edited), format!("{page_of}?done=edited"));
    for (path, status) in [
        (format!("{page_of}/comments/999999"), StatusCode::NOT_FOUND),
        (format!("{page_of}/comments/first"), StatusCode::BAD_REQUEST),
        (
            format!("{}/comments/{comment}", run_href(uuid::Uuid::new_v4())),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(
            post(path.clone(), vec![("comment", "x".to_owned())])
                .await
                .expect("answered")
                .status(),
            status,
            "{path}"
        );
    }
    // a post from another site's page is refused, and changes nothing
    let cross = stack
        .http
        .post(format!("{}{page_of}/comments/{comment}", stack.url))
        .header("origin", "https://evil.example")
        .header("cookie", cookie(&session))
        .form(&[("delete", "1")])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    let deleted = post(
        format!("{page_of}/comments/{comment}"),
        vec![("delete", "1".to_owned())],
    )
    .await
    .expect("answered");
    assert_eq!(location(&deleted), format!("{page_of}?done=deleted"));
    // rejected with its reason, undecided, expected, undecided, ignored, unignored, commented, edited,
    // deleted
    assert_eq!(svs_writes().await, audit + 9);

    // svs:admin: the test hosts
    grant_to(&stack, &alice, "svs", "admin").await;
    let hosts = get("/svs/test-hosts".to_owned()).await.expect("answered");
    assert_eq!(hosts.status(), StatusCode::OK);
    let hosts = hosts.text().await.expect("a page");
    assert!(
        hosts.contains("gui-host-01")
            && hosts.contains(r#"<a href="/svs/test-hosts" aria-current="page">Test hosts</a>"#),
        "{hosts}"
    );
    let added = post(
        "/svs/test-hosts".to_owned(),
        vec![
            ("hostname", "WIN10-02.lab.example".to_owned()),
            ("platform", "windows".to_owned()),
            ("usernames", "LAB\\svc_art, other".to_owned()),
            ("ips", "10.0.0.6".to_owned()),
            ("notes", HOSTILE.to_owned()),
        ],
    )
    .await
    .expect("answered");
    assert_eq!(location(&added), "/svs/test-hosts?done=added");
    let host: i64 = sqlx::query_scalar("SELECT id FROM svs.test_hosts WHERE hostname = 'win10-02'")
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("the host");
    let listed = get("/svs/test-hosts?done=added".to_owned())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        listed.contains("The test host is added.")
            && listed.contains("<td class=\"qa-text\">other, svc_art</td>")
            && !listed.contains("<script>alert"),
        "{listed}"
    );
    for (form, status) in [
        (
            vec![("hostname", "not a host".to_owned())],
            StatusCode::BAD_REQUEST,
        ),
        (
            vec![("hostname", "win10-02".to_owned())],
            StatusCode::CONFLICT,
        ),
    ] {
        assert_eq!(
            post("/svs/test-hosts".to_owned(), form)
                .await
                .expect("answered")
                .status(),
            status
        );
    }
    let edit = get(format!("/svs/test-hosts/{host}"))
        .await
        .expect("answered");
    assert_eq!(edit.status(), StatusCode::OK);
    let edit = edit.text().await.expect("a page");
    let seen = edit
        .split(r#"name="seen" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the form's seen")
        .to_owned();
    let change = |notes: &'static str, seen: String| {
        post(
            format!("/svs/test-hosts/{host}"),
            vec![
                ("hostname", "win10-02".to_owned()),
                ("notes", notes.to_owned()),
                ("seen", seen),
            ],
        )
    };
    let changed = change("lab 4", seen.clone()).await.expect("answered");
    assert_eq!(location(&changed), "/svs/test-hosts?done=changed");
    // the same form again: someone changed the host since it was loaded
    let stale = change("lab 5", seen).await.expect("answered");
    assert_eq!(stale.status(), StatusCode::PRECONDITION_FAILED);
    assert!(
        stale
            .text()
            .await
            .expect("a page")
            .contains("was changed by someone else since you loaded it")
    );
    assert_eq!(
        change("x", "yesterday".to_owned())
            .await
            .expect("answered")
            .status(),
        StatusCode::BAD_REQUEST
    );
    for (path, status) in [
        ("/svs/test-hosts/nope".to_owned(), StatusCode::BAD_REQUEST),
        ("/svs/test-hosts/999999".to_owned(), StatusCode::NOT_FOUND),
        (
            "/svs/test-hosts?cursor=nope".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }
    let removed = post(format!("/svs/test-hosts/{host}/delete"), vec![])
        .await
        .expect("answered");
    assert_eq!(location(&removed), "/svs/test-hosts?done=removed");
    assert_eq!(
        post(format!("/svs/test-hosts/{host}/delete"), vec![])
            .await
            .expect("answered")
            .status(),
        StatusCode::NOT_FOUND
    );
    // added, changed, removed
    assert_eq!(svs_writes().await, audit + 12);
    // and an admin ignores for every test from the run page
    let page = get(page_of.clone())
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(page.contains("ignore_globally"), "{page}");
    assert_eq!(
        decide("ignore_globally").await.expect("answered").status(),
        StatusCode::SEE_OTHER
    );
}

const COVERAGE_SIGNATURE: &str = "c0c0c0c0-2222-4222-8222-222222222222";

fn fixture_catalog_test() -> ace_service::CatalogTest {
    use ace_service::{PlatformHistory, TestHistory, TestState};
    let run = uuid::Uuid::from_u128(0x5b);
    ace_service::CatalogTest {
        guid: uuid::Uuid::from_u128(0x7e57),
        repository: HOSTILE.to_owned(),
        technique: "T1059.001".to_owned(),
        technique_name: Some(HOSTILE.to_owned()),
        name: HOSTILE.to_owned(),
        platforms: vec!["windows".to_owned(), HOSTILE.to_owned()],
        executor: Some(HOSTILE.to_owned()),
        path: HOSTILE.to_owned(),
        commit: "a".repeat(40),
        content_hash: "0".repeat(64),
        first_seen_at: svs_at(),
        removed_at: Some(svs_at()),
        updated_at: svs_at(),
        history: TestHistory {
            state: TestState::Failing,
            run_count: 7,
            last_run: Some(run),
            last_run_at: Some(svs_at()),
            last_reviewed_run: Some(run),
            last_reviewed_at: Some(svs_at()),
            expected: 2,
            recent_runs: 5,
            recent_runs_missing: 2,
            platform_states: [
                (
                    "linux".to_owned(),
                    PlatformHistory {
                        state: TestState::NeverRun,
                        last_reviewed_run: None,
                        last_reviewed_at: None,
                        expected: 0,
                    },
                ),
                (
                    "windows".to_owned(),
                    PlatformHistory {
                        state: TestState::Failing,
                        last_reviewed_run: Some(run),
                        last_reviewed_at: Some(svs_at()),
                        expected: 2,
                    },
                ),
            ]
            .into(),
        },
        exclusion: None,
    }
}

/// A person's exclusion of the fixture test, with hostile text where a person writes it.
fn fixture_exclusion() -> ace_service::TestExclusion {
    ace_service::TestExclusion {
        test_guid: uuid::Uuid::from_u128(0x7e57),
        reason: HOSTILE.to_owned(),
        excluded_by: svs_actor(),
        excluded_at: svs_at(),
        updated_at: svs_at(),
    }
}

fn fixture_coverage_row(technique: &str, platform: &str) -> ace_service::CoverageRow {
    ace_service::CoverageRow {
        technique: technique.to_owned(),
        platform: platform.to_owned(),
        parent: None,
        is_subtechnique: false,
        technique_name: Some(HOSTILE.to_owned()),
        tactics: vec!["TA0002".to_owned()],
        catalog_status: "unknown".to_owned(),
        attack_platform: false,
        state: ace_service::SvsCoverageState::Failing,
        own_state: ace_service::SvsCoverageState::Manual,
        tests_total: 4,
        tests_validated: 1,
        tests_failing: 2,
        tests_stale: 0,
        manual_signatures: 3,
        measured_signatures: 5,
        last_reviewed_at: Some(svs_at()),
        state_changed_at: svs_at(),
        first_seen_at: svs_at(),
        retired_at: Some(svs_at()),
        updated_at: svs_at(),
    }
}

fn fixture_worklist_row(
    technique: &str,
    status: ace_service::WorklistStatus,
    resolved: bool,
) -> ace_service::WorklistRow {
    ace_service::WorklistRow {
        signature_uuid: COVERAGE_SIGNATURE.to_owned(),
        technique: technique.to_owned(),
        technique_name: Some(HOSTILE.to_owned()),
        kind: ace_service::WorklistKind::Declared,
        status,
        declared_as: vec![technique.to_owned(), "T1086".to_owned()],
        tag_present: true,
        signature_counts: true,
        counts: !resolved,
        measured: true,
        measured_techniques: vec!["T1059.001".to_owned()],
        signature_family: Some("hunt".to_owned()),
        signature_name: Some(HOSTILE.to_owned()),
        resolution: resolved.then_some(ace_service::WorklistResolution::Remove),
        reason: resolved.then(|| HOSTILE.to_owned()),
        reference: resolved.then(|| "https://git.example/pull/7?a=1&b=2".to_owned()),
        resolved_by: resolved.then(svs_actor),
        resolved_at: resolved.then(svs_at),
        first_seen_at: svs_at(),
        status_changed_at: svs_at(),
        updated_at: svs_at(),
    }
}

/// The Tests, Coverage and Worklist views, called directly: the tests with their state and run history, a
/// test's page with its settings and decisions by what its viewer holds, coverage with its counts and a
/// failed refresh, a technique's drill-down, and the worklist with its resolution forms, each with hostile
/// text escaped and nothing inline.
#[test]
fn the_svs_coverage_views_draw_tests_coverage_and_the_worklist() {
    use ace_service::{
        CatalogTestDetail, CatalogTestQuery, CoverageQuery, CoverageSnapshotRow, CoverageSummary,
        Expectation, ExpectationState, ManualSignature, MeasuredSignature, MeasuredTechnique,
        MeasuredTest, PlatformCounts, RemovedTest, SignatureWorklist, SvsCoverageRefreshState,
        SvsCoverageState, TechniqueCoverage, TestSettings, TestState, WorklistQuery,
        WorklistStatus,
    };
    let layout = || Layout::new("n", Theme::default(), Some("analyst".to_owned()), "/svs");
    let tabs = |open| Tabs { open, admin: false };
    let test = fixture_catalog_test();
    let run = run_href(uuid::Uuid::from_u128(0x5b));

    // the Tests tab
    let filters = vec!["removed:false".to_owned()];
    let query = CatalogTestQuery {
        filters: vec![FilterEntry::text("Removed", false, &["false"])],
        ..CatalogTestQuery::default()
    };
    let list = drawn_safely(&TestsPage {
        quick: Default::default(),
        layout: layout(),
        view: tests_view(
            tabs("tests"),
            &query,
            &filters,
            std::slice::from_ref(&test),
            Some("c1"),
            Some("c2"),
        ),
    });
    assert!(
        list.contains(&format!(
            r#"<a href="{}">{HOSTILE_ESCAPED}</a> <span class="muted">removed</span>"#,
            test_href(test.guid)
        )),
        "{list}"
    );
    assert!(
        list.contains(r#"<a href="/svs/coverage/T1059.001">T1059.001</a>"#)
            && list.contains(r#"<span class="badge disposition-danger">failing</span>"#)
            && list.contains(&format!(r#"<a href="{run}">2023-11-14 22:13:20 UTC</a>"#))
            && list.contains("<td>2 of 5 missed</td>")
            && list.contains(r#"<td class="num">7</td>"#),
        "{list}"
    );
    assert!(
        list.contains(r#"<a href="/svs/tests?f=removed%3Afalse">First</a>"#)
            && list.contains(
                r#"<a href="/svs/tests?f=removed%3Afalse&#38;cursor=c2" rel="next">Next</a>"#
            )
            && list.contains(r#"href="/api/svs/v1/tests/export/csv?f=removed%3Afalse""#)
            && list.contains(r#"id="filter-removed" name="removed" value="false""#),
        "{list}"
    );
    // each tab opens on its default view, and the open one says so: Tests on the tests in the catalog that
    // nobody excluded
    assert!(
        list.contains(
            r#"<a href="/svs/tests?f=removed%3Afalse&amp;f=excluded%3Afalse" aria-current="page">Tests</a>"#
        )
            && list.contains(
                r#"<a href="/svs/coverage?f=platform%3Awindows%2Clinux%2Cmacos&amp;f=retired%3Afalse">Coverage</a>"#
            )
            && list.contains(r#"<a href="/svs/worklist?f=status%3Aopen">Worklist</a>"#)
            && !list.contains(r#"href="/svs/test-hosts""#),
        "{list}"
    );
    let none = drawn_safely(&TestsPage {
        quick: Default::default(),
        layout: layout(),
        view: tests_view(
            tabs("tests"),
            &CatalogTestQuery::default(),
            &[],
            &[],
            None,
            None,
        ),
    });
    assert!(
        none.contains("No tests.") && !none.contains(">First<"),
        "{none}"
    );
    // an excluded test reads excluded, with why as the state's title
    let excluded_test = ace_service::CatalogTest {
        history: ace_service::TestHistory {
            state: TestState::Excluded,
            ..test.history.clone()
        },
        exclusion: Some(fixture_exclusion()),
        ..test.clone()
    };
    let excluded = drawn_safely(&TestsPage {
        quick: Default::default(),
        layout: layout(),
        view: tests_view(
            tabs("tests"),
            &CatalogTestQuery::default(),
            &[],
            std::slice::from_ref(&excluded_test),
            None,
            None,
        ),
    });
    assert!(
        excluded.contains(&format!(
            r#"<span class="badge disposition-secondary" title="{HOSTILE_ESCAPED}">excluded</span>"#
        )) && !list.contains(" title=\"\">"),
        "{excluded}"
    );

    // a test's page
    let detail = CatalogTestDetail {
        test: test.clone(),
        description: Some(HOSTILE.to_owned()),
        platform_slugs: vec!["windows".to_owned()],
        entry: serde_json::json!({"executor": {"command": HOSTILE}}),
    };
    let settings = TestSettings {
        test_guid: test.guid,
        observation_minutes: Some(45),
        holds_host: true,
        set_by: Some(svs_actor()),
        updated_at: svs_at(),
    };
    let expectation = Expectation {
        test_guid: test.guid,
        platform: "windows".to_owned(),
        signature_uuid: HOSTILE.to_owned(),
        state: ExpectationState::Expected,
        signature_family: Some("yara".to_owned()),
        signature_name: Some(HOSTILE.to_owned()),
        reason: Some(HOSTILE.to_owned()),
        decided_from_run: None,
        decided_by: Some(svs_actor()),
        decided_at: svs_at(),
        updated_at: svs_at(),
    };
    let ignore = |global: bool| Ignore {
        test_guid: (!global).then_some(test.guid),
        signature_uuid: COVERAGE_SIGNATURE.to_owned(),
        signature_family: None,
        signature_name: Some(HOSTILE.to_owned()),
        reason: Some(HOSTILE.to_owned()),
        created_by: Some(svs_actor()),
        created_at: svs_at(),
        updated_at: svs_at(),
    };
    let ignores = [ignore(false), ignore(true)];
    let page_of = test_href(test.guid);
    let draw = |manage: bool, admin: bool, settings: Option<&TestSettings>| {
        drawn_safely(&TestPage {
            layout: layout(),
            view: test_view(
                tabs("tests"),
                &detail,
                settings,
                std::slice::from_ref(&expectation),
                &ignores,
                manage,
                admin,
                Some("Done.".to_owned()),
            ),
        })
    };
    let reader = draw(false, false, Some(&settings));
    assert!(
        reader.contains(HOSTILE_ESCAPED) && !reader.contains("<form method=\"post\" action=\"/svs"),
        "{reader}"
    );
    assert!(
        reader.contains("Runs registered from now on are observed for 45 minutes.")
            && reader.contains("its runs hold their hosts until their attribution window ends")
            && reader.contains(r#"<p class="notice" role="status">Done.</p>"#)
            && reader.contains(
                r#"<a href="/svs/runs?f=test%3A00000000-0000-0000-0000-000000007e57">Its runs</a>"#
            )
            && reader.contains("<td>linux</td>")
            && reader.contains(r#"<span class="badge disposition-secondary">never_run</span>"#)
            && reader.contains("<td>every test</td>")
            && reader.contains("<td>this test</td>"),
        "{reader}"
    );
    // the entry is shown as text
    assert!(reader.contains("&#34;command&#34;"), "{reader}");
    let manager = draw(true, false, Some(&settings));
    assert!(
        manager.contains(&format!(
            r#"<form method="post" action="{page_of}/settings" class="detection-add">"#
        )) && manager.contains(r#"name="observation_minutes" min="1" step="1" value="45""#)
            && manager.contains(r#"name="holds_host" value="1" checked"#)
            && manager.contains(r#"<input type="hidden" name="action" value="clear">"#)
            && manager.contains(&format!(
                r#"<form method="post" action="{page_of}/decide" class="inline"><input type="hidden" name="decision" value="undecide"><input type="hidden" name="platform" value="windows"><input type="hidden" name="signature" value="{HOSTILE_ESCAPED}">"#
            ))
            && manager.contains(r#"name="decision" value="unignore">"#)
            // a global ignore's removal is svs:admin's
            && !manager.contains("unignore_globally"),
        "{manager}"
    );
    let admin = draw(false, true, None);
    assert!(
        admin.contains(r#"name="decision" value="unignore_globally">"#)
            && !admin.contains(r#"value="undecide""#)
            && !admin.contains("/settings")
            && admin.contains("Its runs get the computed window"),
        "{admin}"
    );
    let unset = draw(true, false, None);
    assert!(
        !unset.contains(r#"value="clear""#) && !unset.contains(" checked"),
        "{unset}"
    );
    // test_svs_smoke.py's exclusion section: the form that excludes is svs:run_manage's, and shows only
    // while the test isn't excluded
    assert!(
        manager.contains("Not excluded: it counts toward its technique's coverage")
            && manager.contains(&format!(
                r#"<form method="post" action="{page_of}/exclusion" class="detection-add" id="exclusion-form">"#
            ))
            && manager.contains(r#"<input type="hidden" name="action" value="exclude">"#)
            && manager.contains(r#"name="reason" maxlength="4096" required>"#),
        "{manager}"
    );
    assert!(
        reader.contains(r#"<h3 id="exclusion">Exclusion</h3>"#)
            && !reader.contains("exclusion-form")
            && !admin.contains("exclusion-form"),
        "{reader}"
    );
    let excluded_detail = CatalogTestDetail {
        test: excluded_test.clone(),
        ..detail.clone()
    };
    let draw_excluded = |manage: bool| {
        drawn_safely(&TestPage {
            layout: layout(),
            view: test_view(
                tabs("tests"),
                &excluded_detail,
                None,
                &[],
                &[],
                manage,
                false,
                None,
            ),
        })
    };
    let excluded_reader = draw_excluded(false);
    assert!(
        excluded_reader.contains(&format!(
            "Excluded by {HOSTILE_ESCAPED} at 2023-11-14 22:13:20 UTC: {HOSTILE_ESCAPED}"
        )) && excluded_reader
            .contains(r#"<span class="badge disposition-secondary">excluded</span>"#)
            && !excluded_reader.contains("/exclusion"),
        "{excluded_reader}"
    );
    let excluded_manager = draw_excluded(true);
    assert!(
        excluded_manager.contains(&format!(
            r#"<form method="post" action="{page_of}/exclusion" class="inline"><input type="hidden" name="action" value="include"><button type="submit">Include it again</button></form>"#
        )) && !excluded_manager.contains("exclusion-form"),
        "{excluded_manager}"
    );

    // the Coverage tab
    let rows = [
        fixture_coverage_row("T1234", "windows"),
        ace_service::CoverageRow {
            technique: "T1059.001".to_owned(),
            parent: Some("T1059".to_owned()),
            is_subtechnique: true,
            catalog_status: "active".to_owned(),
            attack_platform: true,
            state: SvsCoverageState::None,
            own_state: SvsCoverageState::None,
            tests_total: 0,
            tests_validated: 0,
            tests_failing: 0,
            manual_signatures: 0,
            measured_signatures: 0,
            last_reviewed_at: None,
            retired_at: None,
            ..fixture_coverage_row("T1059.001", "windows")
        },
    ];
    let counts = |pairs: &[(&str, i64)]| {
        pairs
            .iter()
            .map(|(state, count)| ((*state).to_owned(), *count))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let summary = |refreshed: bool, error: Option<&str>| CoverageSummary {
        rows: 12,
        states: counts(&[("failing", 2), ("none", 9), ("validated", 1), ("stale", 0)]),
        own_states: counts(&[("none", 12)]),
        platforms: vec![PlatformCounts {
            platform: "windows".to_owned(),
            rows: 12,
            states: counts(&[("failing", 2)]),
            own_states: counts(&[]),
        }],
        refresh: Some(SvsCoverageRefreshState {
            attack_release: Some("v99.0".to_owned()),
            refreshed_at: refreshed.then(svs_at),
            duration_ms: Some(12),
            rows: 12,
            changed: 3,
            retired: 1,
            unknown_tags: 4,
            ignored_tags: 5,
            error: error.map(str::to_owned),
        }),
    };
    let coverage_filters = vec!["state:failing".to_owned()];
    let coverage_query = CoverageQuery {
        filters: vec![FilterEntry::text("State", false, &["failing"])],
        ..CoverageQuery::default()
    };
    let coverage = drawn_safely(&CoveragePage {
        quick: Default::default(),
        layout: layout(),
        view: coverage_view(
            tabs("coverage"),
            &coverage_query,
            &coverage_filters,
            &summary(true, Some(HOSTILE)),
            &rows,
            None,
            Some("c2"),
        ),
    });
    assert!(
        coverage.contains(
            r#"<a href="/svs/coverage/T1234">T1234</a> <span class="muted">unknown, a test&#39;s platform, retired</span>"#
        ) && coverage.contains(r#"<span class="badge disposition-danger">failing</span>"#)
            && coverage.contains("<td>manual</td>")
            && coverage.contains("<td>1 validated, 2 failing of 4</td>")
            && coverage.contains(r#"<td class="nowrap"><a href="/svs/coverage/T1059.001">T1059.001</a></td>"#)
            && coverage.contains(r#"<span class="badge disposition-secondary">none</span>"#),
        "{coverage}"
    );
    assert!(
        coverage.contains("12 rows: 2 failing, 1 validated, 9 none")
            && coverage.contains(
                "Refreshed 2023-11-14 22:13:20 UTC against ATT&#38;CK v99.0: 12 rows, 3 changed, 4 tags \
                 naming an unknown technique, 5 tags that aren&#39;t technique ids."
            )
            && coverage.contains(&format!(
                r#"<p class="error" role="alert">The latest refresh failed: {HOSTILE_ESCAPED}</p>"#
            ))
            && coverage.contains(r#"href="/api/svs/v1/coverage/export/ndjson?f=state%3Afailing""#)
            && coverage.contains(
                r#"<a href="/svs/coverage?f=state%3Afailing&#38;cursor=c2" rel="next">Next</a>"#
            )
            && coverage.contains(r#"aria-current="page">Coverage</a>"#),
        "{coverage}"
    );
    let never = drawn_safely(&CoveragePage {
        quick: Default::default(),
        layout: layout(),
        view: coverage_view(
            tabs("coverage"),
            &CoverageQuery::default(),
            &[],
            &CoverageSummary {
                rows: 0,
                states: counts(&[]),
                own_states: counts(&[]),
                platforms: vec![],
                refresh: None,
            },
            &[],
            None,
            None,
        ),
    });
    assert!(
        never.contains("Coverage has never been refreshed.")
            && never.contains("No coverage rows.")
            && never.contains("0 rows ·")
            && !never.contains(r#"role="alert""#),
        "{never}"
    );

    // a technique's page
    let technique = TechniqueCoverage {
        requested: " t1086 ".to_owned(),
        technique: "T1059.001".to_owned(),
        name: Some(HOSTILE.to_owned()),
        parent: Some("T1059".to_owned()),
        is_subtechnique: true,
        catalog_status: "active".to_owned(),
        tactics: vec!["TA0002".to_owned()],
        attack_release: "v99.0".to_owned(),
        refreshed_at: Some(svs_at()),
        rows: vec![rows[1].clone()],
        sub_technique_rows: vec![rows[0].clone()],
        tests: vec![ace_service::CoverageTestRow {
            guid: test.guid,
            name: HOSTILE.to_owned(),
            test_technique: "T1086".to_owned(),
            technique: "T1059.001".to_owned(),
            platform: "windows".to_owned(),
            test_state: TestState::AwaitingReview,
            contribution: SvsCoverageState::Stale,
            last_reviewed_run: Some(uuid::Uuid::from_u128(0x5b)),
            last_reviewed_at: Some(svs_at()),
            expected_signatures: vec![COVERAGE_SIGNATURE.to_owned()],
        }],
        measured_signatures: vec![MeasuredSignature {
            signature_uuid: HOSTILE.to_owned(),
            name: None,
            family: Some("yara".to_owned()),
            tests: vec![(test.guid, "windows".to_owned())],
        }],
        manual_signatures: vec![
            ManualSignature {
                signature_uuid: COVERAGE_SIGNATURE.to_owned(),
                name: Some(HOSTILE.to_owned()),
                family: "hunt".to_owned(),
                declared: "T1086".to_owned(),
                technique: "T1059.001".to_owned(),
                counts: false,
                reason: Some("removed".to_owned()),
            },
            ManualSignature {
                signature_uuid: "another".to_owned(),
                name: None,
                family: "yara".to_owned(),
                declared: "T1059.001".to_owned(),
                technique: "T1059.001".to_owned(),
                counts: true,
                reason: None,
            },
        ],
        removed_tests: vec![RemovedTest {
            guid: test.guid,
            name: HOSTILE.to_owned(),
            technique: "T1086".to_owned(),
            removed_at: Some(svs_at()),
        }],
        excluded_tests: vec![ace_service::ExcludedTest {
            guid: test.guid,
            name: HOSTILE.to_owned(),
            technique: "T1059.001".to_owned(),
            exclusion: fixture_exclusion(),
        }],
    };
    let snapshot = CoverageSnapshotRow {
        snapshot_date: "2026-10-16".parse().expect("a day"),
        technique: "T1059.001".to_owned(),
        platform: "windows".to_owned(),
        attack_release: "v99.0".to_owned(),
        parent: Some("T1059".to_owned()),
        is_subtechnique: true,
        state: SvsCoverageState::Validated,
        own_state: SvsCoverageState::Validated,
        tests_total: 1,
        tests_validated: 1,
        tests_failing: 0,
        tests_stale: 0,
        manual_signatures: 0,
        measured_signatures: 1,
        updated_at: svs_at(),
    };
    let drill = drawn_safely(&TechniquePage {
        layout: layout(),
        view: technique_view(tabs("coverage"), &technique, &[snapshot]),
    });
    assert!(
        drill.contains(r#"<a href="/svs/coverage/T1059">T1059</a> / <code>T1059.001</code>"#)
            && drill.contains("<th>Asked for</th><td class=\"qa-text\">t1086 (revoked, now this technique)</td>")
            && drill.contains(r#"<a href="/svs/tests?f=technique%3AT1059.001">Its tests</a>"#)
            && drill.contains(r#"<a href="/svs/runs?f=technique%3AT1059.001">Its runs</a>"#)
            && drill.contains(&format!(
                r#"<a href="{page_of}">{HOSTILE_ESCAPED}</a>"#
            ))
            && drill.contains(r#"<span class="badge disposition-warning">awaiting_review</span>"#)
            && drill.contains("<td>stale</td>")
            && drill.contains("tagged T1086, which counts as T1059.001")
            && drill.contains("doesn&#39;t count: resolved remove on the worklist")
            && drill.contains("<td>tagged T1059.001</td>")
            && drill.contains("<td>counts</td>")
            && drill.contains("<td>1 test on a platform</td>")
            && drill.contains(r#"<td class="nowrap">2026-10-16</td>"#)
            && drill.contains(
                r#"href="/api/svs/v1/coverage/history/export/csv?f=technique%3AT1059.001&#38;f=level%3Asub-technique&#38;f=date%3A-365d""#
            ),
        "{drill}"
    );
    // the technique's excluded tests, with who excluded each, when and why
    assert!(
        drill.contains("<h3>Excluded tests</h3>")
            && drill.contains(&format!(
                r#"<td class="qa-text"><a href="{page_of}">{HOSTILE_ESCAPED} (T1059.001)</a></td>"#
            ))
            && drill.contains(r#"<td class="nowrap">2023-11-14 22:13:20 UTC</td>"#)
            && drill.contains(&format!(r#"<td class="qa-text">{HOSTILE_ESCAPED}</td>"#)),
        "{drill}"
    );
    let no_exclusions = drawn_safely(&TechniquePage {
        layout: layout(),
        view: technique_view(
            tabs("coverage"),
            &TechniqueCoverage {
                excluded_tests: vec![],
                ..technique.clone()
            },
            &[],
        ),
    });
    assert!(
        no_exclusions.contains(r#"<tr><td colspan="4" class="muted">None.</td></tr>"#),
        "{no_exclusions}"
    );
    // a signature's uuid in a link is percent-encoded, and hostile text never opens a tag
    assert!(
        drill.contains(&format!(r#"<a href="{}">"#, signature_href(HOSTILE)))
            && signature_href(HOSTILE).starts_with("/svs/worklist/%22%3E%3Cscript%3E"),
        "{drill}"
    );
    assert_eq!(technique_href("T1059.001"), "/svs/coverage/T1059.001");

    // the Worklist tab
    let open = fixture_worklist_row("T1547", WorklistStatus::Open, false);
    let pending = fixture_worklist_row("T1059", WorklistStatus::RemovePending, true);
    let confirmed = ace_service::WorklistRow {
        kind: ace_service::WorklistKind::Undeclared,
        ..fixture_worklist_row("T1059.001", WorklistStatus::Undeclared, false)
    };
    let worklist_rows = [open.clone(), pending.clone(), confirmed.clone()];
    let worklist_filters = vec!["status:open".to_owned()];
    let worklist_query = WorklistQuery {
        filters: vec![FilterEntry::text("Status", false, &["open"])],
        ..WorklistQuery::default()
    };
    let draw_worklist = |manage: bool, notice: Option<String>| {
        drawn_safely(&WorklistPage {
            quick: Default::default(),
            layout: layout(),
            view: worklist_view(
                tabs("worklist"),
                &worklist_query,
                &worklist_filters,
                &worklist_rows,
                Some("c1"),
                None,
                manage,
                notice,
            ),
        })
    };
    let read_only = draw_worklist(false, None);
    assert!(
        read_only.contains(&format!(
            r#"<a href="{}">{HOSTILE_ESCAPED}</a> <code class="muted">{COVERAGE_SIGNATURE}</code>"#,
            signature_href(COVERAGE_SIGNATURE)
        )) && read_only.contains(r#"<a href="/svs/coverage/T1547">T1547</a>"#)
            && read_only.contains(
                r#"<span class="badge disposition-warning">open</span> <span class="muted">counts</span>"#
            )
            && read_only.contains(
                r#"<span class="badge disposition-warning">remove_pending</span> <span class="muted">doesn&#39;t count</span>"#
            )
            && read_only.contains("<td>T1547, T1086</td>")
            && read_only.contains(&format!("remove: {HOSTILE_ESCAPED}"))
            && read_only.contains(
                r#"<a href="https://git.example/pull/7?a=1&#38;b=2" rel="noopener noreferrer">reference</a>"#
            )
            && !read_only.contains("<form method=\"post\" action=\"/svs")
            && !read_only.contains("type=\"checkbox\""),
        "{read_only}"
    );
    let managed = draw_worklist(true, Some(bulk_notice(2, 1, 0)));
    assert!(
        managed.contains(r#"<form method="post" action="/svs/worklist/resolve" id="worklist-resolve" class="run-actions">"#)
            && managed.contains(r#"<input type="hidden" name="back" value="/svs/worklist?f=status%3Aopen&#38;cursor=c1">"#)
            && managed.contains(&format!(
                r#"<input type="checkbox" name="row" value="{COVERAGE_SIGNATURE}|T1547" form="worklist-resolve""#
            ))
            && managed.contains(&format!(r#"value="{COVERAGE_SIGNATURE}|T1059""#))
            // an informational row can't be resolved, so it has no box
            && !managed.contains(&format!(r#"value="{COVERAGE_SIGNATURE}|T1059.001""#))
            && managed.contains(
                "2 rows resolved. 1 row left alone: only open, kept and remove_pending rows can be resolved."
            ),
        "{managed}"
    );
    assert_eq!(bulk_notice(1, 0, 3), "1 row resolved. 3 rows not found.");

    // a signature's page
    let signature = SignatureWorklist {
        signature_uuid: COVERAGE_SIGNATURE.to_owned(),
        signature_family: Some("hunt".to_owned()),
        signature_name: Some(HOSTILE.to_owned()),
        rows: worklist_rows.to_vec(),
        measured: vec![MeasuredTechnique {
            technique: "T1059.001".to_owned(),
            technique_name: Some(HOSTILE.to_owned()),
            tests: vec![MeasuredTest {
                guid: test.guid,
                name: Some(HOSTILE.to_owned()),
                platform: "windows".to_owned(),
            }],
        }],
    };
    let of_signature = signature_href(COVERAGE_SIGNATURE);
    let draw_signature = |manage: bool| {
        drawn_safely(&SignaturePage {
            layout: layout(),
            view: signature_view(tabs("worklist"), &signature, manage, None),
        })
    };
    let plain = draw_signature(false);
    assert!(
        plain.contains(&format!(
            r#"<a href="{page_of}">{HOSTILE_ESCAPED} on windows</a>"#
        )) && plain.contains(r#"<a href="/svs/worklist?f=status%3Aopen">Worklist</a>"#)
            && !plain.contains("<form method=\"post\" action=\"/svs"),
        "{plain}"
    );
    let forms = draw_signature(true);
    let seen = "2023-11-14T22:13:20.000000Z";
    assert!(
        forms.contains(&format!(
            r#"<form method="post" action="{of_signature}/resolve" class="inline">
            <input type="hidden" name="technique" value="T1547">
            <input type="hidden" name="seen" value="{seen}">"#
        )) && forms.contains(r#"<button type="submit" name="resolution" value="keep">Keep</button>"#)
            && forms.contains(r#"<button type="submit" name="resolution" value="remove">Remove</button>"#)
            // only a resolved row has a resolution to clear
            && forms.matches(r#"name="resolution" value="reopen""#).count() == 1
            && forms.contains(&format!(
                r#"<input type="hidden" name="technique" value="T1059"><input type="hidden" name="seen" value="{seen}"><input type="hidden" name="resolution" value="reopen">"#
            ))
            // the informational row has no form
            && forms.matches(r#"name="resolution" value="keep""#).count() == 2,
        "{forms}"
    );
}

/// The Tests, Coverage and Worklist pages through the server: signed out goes to the login; without
/// `svs:run_read` each page and post is 403; with it the pages draw, with no forms, and their errors;
/// `svs:run_manage` adds a test's settings and decisions and the worklist's resolutions, which a stale
/// page can't make; a post from another site is refused; and each write has its audit row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_svs_coverage_pages_need_run_read_then_run_manage() {
    let pinned = |service: Service| {
        service.with_attack_catalog(Arc::new(ace_core::testing::attack_catalog()))
    };
    let stack = stack_of_db(Catalog::new(vec![]), |service, _| {
        Gui::new(pinned(service), Transport::Plain)
    })
    .await;
    let db = stack.test_db.db();
    let service = pinned(stack.service.clone());
    let alice = user(&stack, "alice").await;
    let boss = user(&stack, "boss").await;
    for minor in ["admin", "run_manage", "run_read"] {
        grant_to(&stack, &boss, "svs", minor).await;
    }
    let component = |name: &str| Actor::Internal {
        id: Component::new(name).expect("a valid name"),
    };

    // a test of T1059.001 that expects a hunt tagged T1547, both named by hostile text
    let guid = uuid::Uuid::from_u128(0x7e58);
    sqlx::query(
        "INSERT INTO svs.catalog_tests
             (guid, repository, technique, technique_name, name, description, platforms, test,
              content_hash, commit, path)
         VALUES ($1, 'atomic-red-team', 'T1059.001', 'PowerShell', $2, $2, '{windows}',
                 jsonb_build_object('name', $2), repeat('0', 64), repeat('a', 40),
                 'atomics/T1059.001/T1059.001.yaml')",
    )
    .bind(guid)
    .bind(HOSTILE)
    .execute(db.pool())
    .await
    .expect("a catalog test");
    service
        .set_svs_expectation(
            &boss,
            &guid.to_string(),
            Some("windows"),
            COVERAGE_SIGNATURE,
            "expected",
            None,
            None,
            ace_service::Precondition::None,
            chrono::Utc::now(),
        )
        .await
        .expect("expects the hunt");
    let recorded: ace_core::svs::windows::RecordedHunt =
        serde_json::from_value(serde_json::json!({
            "uuid": COVERAGE_SIGNATURE, "name": HOSTILE, "enabled": true, "latency_seconds": 3600,
            "suppression_seconds": null, "per_group": false, "content_hash": "c".repeat(64),
            "tags": ["mitre:T1547"],
        }))
        .expect("a recorded hunt");
    service
        .sync_hunts(
            &component("hunter"),
            "coverage",
            &[ace_service::LoadedHuntRow {
                kind: "coverage".to_owned(),
                path: "coverage.yaml".to_owned(),
                name: Some(HOSTILE.to_owned()),
                uuid: Some(COVERAGE_SIGNATURE.to_owned()),
                enabled: Some(true),
                frequency: Some("00:10:00".to_owned()),
                error: None,
                svs: Some(recorded),
            }],
        )
        .await
        .expect("records the hunt");
    service
        .write_svs_coverage_snapshot(
            &component("scheduler:svs_coverage_snapshot"),
            None,
            chrono::Utc::now(),
        )
        .await
        .expect("refreshes and files a snapshot");

    let test_page = test_href(guid);
    let signature_page = signature_href(COVERAGE_SIGNATURE);
    let pages = [
        "/svs/tests".to_owned(),
        test_page.clone(),
        "/svs/coverage".to_owned(),
        "/svs/coverage/T1547".to_owned(),
        "/svs/worklist".to_owned(),
        signature_page.clone(),
    ];
    for path in &pages {
        let page = stack.get(path).send().await.expect("answered");
        assert_eq!(page.status(), StatusCode::SEE_OTHER, "{path}");
        assert!(location(&page).starts_with("/login?next="), "{path}");
    }
    let session = session_of(&stack, "alice").await;
    let get = |path: String| stack.get(&path).header("cookie", cookie(&session)).send();
    let post = |path: String, form: Vec<(&'static str, String)>| {
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        stack
            .post(&path, &form)
            .header("cookie", cookie(&session))
            .send()
    };
    let text = async |path: String| {
        let page = get(path.clone()).await.expect("answered");
        assert_eq!(page.status(), StatusCode::OK, "{path}");
        page.text().await.expect("a page")
    };
    let settings = |action: &'static str, minutes: &'static str| {
        post(
            format!("{test_page}/settings"),
            vec![
                ("action", action.to_owned()),
                ("observation_minutes", minutes.to_owned()),
                ("holds_host", "1".to_owned()),
            ],
        )
    };
    let decide = |decision: &'static str, signature: &'static str| {
        post(
            format!("{test_page}/decide"),
            vec![
                ("decision", decision.to_owned()),
                ("platform", "windows".to_owned()),
                ("signature", signature.to_owned()),
            ],
        )
    };
    let resolve = |resolution: &'static str, reason: &'static str, seen: String| {
        post(
            format!("{signature_page}/resolve"),
            vec![
                ("technique", "T1547".to_owned()),
                ("resolution", resolution.to_owned()),
                ("reason", reason.to_owned()),
                ("seen", seen),
            ],
        )
    };
    let bulk = |rows: Vec<String>, resolution: &'static str, back: &'static str| {
        let mut form: Vec<(&'static str, String)> =
            rows.into_iter().map(|row| ("row", row)).collect();
        form.extend([
            ("resolution", resolution.to_owned()),
            ("reason", "bulk".to_owned()),
            ("back", back.to_owned()),
        ]);
        post("/svs/worklist/resolve".to_owned(), form)
    };
    let exclusion = |action: &'static str, reason: &'static str| {
        post(
            format!("{test_page}/exclusion"),
            vec![("action", action.to_owned()), ("reason", reason.to_owned())],
        )
    };
    let row_key = format!("{COVERAGE_SIGNATURE}|T1547");

    // without svs:run_read: nothing
    for path in &pages {
        assert_eq!(
            get(path.clone()).await.expect("answered").status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
    for refused in [
        settings("set", "45").await,
        decide("undecide", COVERAGE_SIGNATURE).await,
        exclusion("exclude", "no PowerShell here").await,
        exclusion("include", "").await,
        resolve("keep", "why", String::new()).await,
        bulk(vec![row_key.clone()], "keep", "/svs/worklist").await,
    ] {
        assert_eq!(refused.expect("answered").status(), StatusCode::FORBIDDEN);
    }

    // svs:run_read: the pages, with no forms
    grant_to(&stack, &alice, "svs", "run_read").await;
    let svs_writes = || {
        sqlx_count(
            &stack.test_db,
            "SELECT count(*) FROM service.audit WHERE action LIKE '%svs%'",
        )
    };
    let audit = svs_writes().await;
    let tests = text("/svs/tests?f=removed%3Afalse".to_owned()).await;
    assert!(
        tests.contains(&format!(r#"<a href="{test_page}">"#))
            && tests.contains(r#"<span class="badge disposition-secondary">never_run</span>"#)
            && tests.contains(r#"aria-current="page">Tests</a>"#)
            && !tests.contains("<script>alert"),
        "{tests}"
    );
    let folded = get("/svs/tests?technique=t1059&removed=false".to_owned())
        .await
        .expect("answered");
    assert_eq!(folded.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&folded),
        "/svs/tests?f=technique%3AT1059&f=removed%3Afalse"
    );
    let test = text(test_page.clone()).await;
    assert!(
        test.contains(COVERAGE_SIGNATURE)
            && test.contains("<td>expected</td>")
            && test.contains("Its runs get the computed window")
            && !test.contains("<script>alert")
            && !test.contains("<form method=\"post\" action=\"/svs"),
        "{test}"
    );
    let coverage = text("/svs/coverage".to_owned()).await;
    assert!(
        coverage.contains(r#"<a href="/svs/coverage/T1547">T1547</a>"#)
            && coverage.contains(r#"<span class="badge disposition-info">manual</span>"#)
            && coverage.contains("against ATT&#38;CK v99.0: 5 rows")
            && coverage.contains("5 rows: 1 manual, 2 untested, 2 none"),
        "{coverage}"
    );
    let narrowed = text("/svs/coverage?f=state%3Amanual".to_owned()).await;
    assert!(
        narrowed.contains("1 rows: 1 manual") && !narrowed.contains("/svs/coverage/T1059.001"),
        "{narrowed}"
    );
    let drill = text("/svs/coverage/t1547".to_owned()).await;
    assert!(
        drill.contains("Boot or Logon Autostart Execution")
            && drill.contains(&format!(
                "<code class=\"muted\">{COVERAGE_SIGNATURE}</code>"
            ))
            && drill.contains("<td>tagged T1547</td>")
            && drill.contains(&chrono::Utc::now().date_naive().to_string())
            && !drill.contains("<script>alert"),
        "{drill}"
    );
    let worklist = text("/svs/worklist?f=status%3Aopen".to_owned()).await;
    assert!(
        worklist.contains(&format!(r#"<a href="{signature_page}">"#))
            && worklist.contains(r#"<span class="badge disposition-warning">open</span>"#)
            && !worklist.contains("<script>alert")
            && !worklist.contains("<form method=\"post\" action=\"/svs"),
        "{worklist}"
    );
    let signature = text(signature_page.clone()).await;
    assert!(
        signature.contains(&format!(r#"<a href="{test_page}">"#))
            && signature.contains("PowerShell")
            && !signature.contains("<form method=\"post\" action=\"/svs"),
        "{signature}"
    );
    for (path, status) in [
        (
            "/svs/tests?f=technique%3Apowershell",
            StatusCode::BAD_REQUEST,
        ),
        ("/svs/tests?cursor=nope", StatusCode::BAD_REQUEST),
        ("/svs/tests/nope", StatusCode::BAD_REQUEST),
        (
            "/svs/tests/00000000-0000-0000-0000-00000000dead",
            StatusCode::NOT_FOUND,
        ),
        ("/svs/coverage?f=state%3Agreat", StatusCode::BAD_REQUEST),
        ("/svs/coverage?f=tactic%3ATA9999", StatusCode::BAD_REQUEST),
        ("/svs/coverage?cursor=nope", StatusCode::BAD_REQUEST),
        ("/svs/coverage/powershell", StatusCode::BAD_REQUEST),
        ("/svs/coverage/T9999", StatusCode::NOT_FOUND),
        ("/svs/worklist?f=status%3Adone", StatusCode::BAD_REQUEST),
        ("/svs/worklist?cursor=nope", StatusCode::BAD_REQUEST),
        ("/svs/worklist/no-such-signature", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            get(path.to_owned()).await.expect("answered").status(),
            status,
            "{path}"
        );
    }
    // reading writes nothing, and a reader's post is the service's refusal
    for refused in [
        settings("set", "45").await,
        decide("undecide", COVERAGE_SIGNATURE).await,
        exclusion("exclude", "no PowerShell here").await,
        exclusion("include", "").await,
        resolve("keep", "why", String::new()).await,
        bulk(vec![row_key.clone()], "keep", "/svs/worklist").await,
    ] {
        assert_eq!(refused.expect("answered").status(), StatusCode::FORBIDDEN);
    }
    assert_eq!(svs_writes().await, audit);

    // svs:run_manage: a test's settings and decisions
    grant_to(&stack, &alice, "svs", "run_manage").await;
    let test = text(test_page.clone()).await;
    assert!(
        test.contains(&format!(
            r#"<form method="post" action="{test_page}/settings" class="detection-add">"#
        )) && test.contains(r#"<input type="hidden" name="decision" value="undecide">"#)
            && !test.contains(r#"value="clear""#),
        "{test}"
    );
    let set = settings("set", "45").await.expect("answered");
    assert_eq!(set.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&set), format!("{test_page}?done=settings"));
    let after = text(location(&set).to_owned()).await;
    assert!(
        after.contains("The test&#39;s settings are set for runs registered from now on.")
            && after.contains("observed for 45 minutes")
            && after.contains(r#"value="clear""#),
        "{after}"
    );
    for (action, minutes, status) in [
        ("set", "soon", StatusCode::BAD_REQUEST),
        ("set", "0", StatusCode::BAD_REQUEST),
        ("burn", "45", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            settings(action, minutes).await.expect("answered").status(),
            status,
            "{action} {minutes}"
        );
    }
    let cleared = settings("clear", "").await.expect("answered");
    assert_eq!(location(&cleared), format!("{test_page}?done=cleared"));
    assert_eq!(
        settings("clear", "").await.expect("answered").status(),
        StatusCode::NOT_FOUND
    );
    for (decision, signature, status) in [
        ("promote", COVERAGE_SIGNATURE, StatusCode::BAD_REQUEST),
        // nothing is ignored, and a global ignore is svs:admin's
        ("unignore", COVERAGE_SIGNATURE, StatusCode::NOT_FOUND),
        (
            "unignore_globally",
            COVERAGE_SIGNATURE,
            StatusCode::FORBIDDEN,
        ),
        ("undecide", "no-such-signature", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            decide(decision, signature)
                .await
                .expect("answered")
                .status(),
            status,
            "{decision}"
        );
    }
    assert_eq!(
        post(
            "/svs/tests/nope/settings".to_owned(),
            vec![("action", "clear".to_owned())]
        )
        .await
        .expect("answered")
        .status(),
        StatusCode::BAD_REQUEST
    );

    // the test's exclusion (batch 10): excluded with a reason, it leaves the Tests tab's default view and
    // is listed apart on its technique's page; included again, it is back
    for (action, reason, status) in [
        ("exclude", "   ", StatusCode::BAD_REQUEST),
        ("burn", "why", StatusCode::BAD_REQUEST),
        ("include", "", StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            exclusion(action, reason).await.expect("answered").status(),
            status,
            "{action}"
        );
    }
    let excluded = exclusion("exclude", "no PowerShell here")
        .await
        .expect("answered");
    assert_eq!(excluded.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&excluded), format!("{test_page}?done=excluded"));
    let after = text(location(&excluded).to_owned()).await;
    assert!(
        after.contains("The test is excluded: the next coverage refresh leaves it out.")
            && after.contains("Excluded by alice at ")
            && after.contains(": no PowerShell here</p>")
            && after.contains(r#"<span class="badge disposition-secondary">excluded</span>"#)
            && after.contains(r#"<input type="hidden" name="action" value="include">"#)
            && !after.contains("exclusion-form"),
        "{after}"
    );
    let default_view = text("/svs/tests?f=removed%3Afalse&f=excluded%3Afalse".to_owned()).await;
    assert!(
        !default_view.contains(&format!(r#"<a href="{test_page}">"#))
            && default_view.contains("No tests."),
        "{default_view}"
    );
    let excluded_view = text("/svs/tests?f=excluded%3Atrue".to_owned()).await;
    assert!(
        excluded_view.contains(&format!(r#"<a href="{test_page}">"#))
            && excluded_view.contains(r#"title="no PowerShell here">excluded</span>"#),
        "{excluded_view}"
    );
    let drill_excluded = text("/svs/coverage/T1059.001".to_owned()).await;
    assert!(
        drill_excluded.contains(&format!(r#"<td class="qa-text"><a href="{test_page}">"#))
            && drill_excluded.contains(r#"<td class="qa-text">no PowerShell here</td>"#),
        "{drill_excluded}"
    );
    let included = exclusion("include", "").await.expect("answered");
    assert_eq!(location(&included), format!("{test_page}?done=included"));
    let back = text(location(&included).to_owned()).await;
    assert!(
        back.contains("The test is included again.")
            && back.contains("exclusion-form")
            && back.contains(r#"<span class="badge disposition-secondary">never_run</span>"#),
        "{back}"
    );

    // the worklist's resolutions: one row from the signature's page, with what the page showed
    let signature = text(signature_page.clone()).await;
    let seen = signature
        .split(r#"name="seen" value=""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the row's updated_at")
        .to_owned();
    assert!(
        signature.contains(&format!(
            r#"<form method="post" action="{signature_page}/resolve" class="inline">"#
        )) && !signature.contains(r#"value="reopen""#),
        "{signature}"
    );
    let kept = resolve("keep", "a test can't reach it", seen.clone())
        .await
        .expect("answered");
    assert_eq!(kept.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&kept), format!("{signature_page}?done=keep"));
    let after = text(location(&kept).to_owned()).await;
    assert!(
        after.contains("The tag is kept: it covers something no test reaches.")
            && after.contains(r#"<span class="badge disposition-info">kept</span>"#)
            && after.contains("keep: a test can&#39;t reach it")
            && after.contains(r#"value="reopen""#),
        "{after}"
    );
    // the same form again, from the page as it was: refused, not resolved twice
    assert_eq!(
        resolve("remove", "from a stale page", seen.clone())
            .await
            .expect("answered")
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(
        resolve("reopen", "", seen)
            .await
            .expect("answered")
            .status(),
        StatusCode::PRECONDITION_FAILED
    );
    for (resolution, reason, seen, status) in [
        ("maybe", "why", "", StatusCode::BAD_REQUEST),
        ("keep", " ", "", StatusCode::BAD_REQUEST),
        ("keep", "why", "yesterday", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            resolve(resolution, reason, seen.to_owned())
                .await
                .expect("answered")
                .status(),
            status,
            "{resolution}"
        );
    }
    let reopened = resolve("reopen", "", String::new())
        .await
        .expect("answered");
    assert_eq!(location(&reopened), format!("{signature_page}?done=reopen"));
    assert_eq!(
        resolve("reopen", "", String::new())
            .await
            .expect("answered")
            .status(),
        StatusCode::NOT_FOUND
    );
    // a row of another signature's page, and a row that can't be resolved
    assert_eq!(
        post(
            "/svs/worklist/no-such-signature/resolve".to_owned(),
            vec![
                ("technique", "T1547".to_owned()),
                ("resolution", "keep".to_owned()),
                ("reason", "why".to_owned()),
            ],
        )
        .await
        .expect("answered")
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        post(
            format!("{signature_page}/resolve"),
            vec![
                ("technique", "T1059.001".to_owned()),
                ("resolution", "keep".to_owned()),
                ("reason", "why".to_owned()),
            ],
        )
        .await
        .expect("answered")
        .status(),
        StatusCode::CONFLICT
    );

    // the ticked rows from the list
    let worklist = text("/svs/worklist?f=status%3Aopen".to_owned()).await;
    assert!(
        worklist.contains(&format!(
            r#"<input type="checkbox" name="row" value="{row_key}" form="worklist-resolve""#
        )) && worklist
            .contains(r#"<input type="hidden" name="back" value="/svs/worklist?f=status%3Aopen">"#),
        "{worklist}"
    );
    let done = bulk(
        vec![
            row_key.clone(),
            format!("{COVERAGE_SIGNATURE}|T1059.001"),
            "no-such-signature|T1547".to_owned(),
        ],
        "remove",
        "/svs/worklist?f=status%3Aopen",
    )
    .await
    .expect("answered");
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&done),
        "/svs/worklist?f=status%3Aopen&done=bulk&ok=1&left=1&missing=1"
    );
    let said = text(location(&done).to_owned()).await;
    assert!(
        said.contains(
            "1 row resolved. 1 row left alone: only open, kept and remove_pending rows can be \
             resolved. 1 row not found."
        ) && said.contains("No worklist rows."),
        "{said}"
    );
    // a notice is counts, never text from the address
    let forged = text("/svs/worklist?done=bulk&ok=%3Cb%3E&said=%3Cscript%3E".to_owned()).await;
    assert!(
        forged.contains("0 rows resolved.")
            && !forged.contains("<script>")
            && !forged.contains("<b>"),
        "{forged}"
    );
    // it goes back to the worklist and nowhere else
    let elsewhere = bulk(vec![row_key.clone()], "keep", "https://evil.example/")
        .await
        .expect("answered");
    assert!(
        location(&elsewhere).starts_with("/svs/worklist?done=bulk"),
        "{}",
        location(&elsewhere)
    );
    for (rows, resolution, status) in [
        (vec![], "keep", StatusCode::BAD_REQUEST),
        (vec!["no-bar".to_owned()], "keep", StatusCode::BAD_REQUEST),
        (vec![row_key.clone()], "maybe", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(
            bulk(rows, resolution, "/svs/worklist")
                .await
                .expect("answered")
                .status(),
            status,
            "{resolution}"
        );
    }

    // a post from another site's page is refused, and changes nothing
    let before = svs_writes().await;
    for path in [
        format!("{signature_page}/resolve"),
        "/svs/worklist/resolve".to_owned(),
        format!("{test_page}/settings"),
        format!("{test_page}/decide"),
    ] {
        let cross = stack
            .http
            .post(format!("{}{path}", stack.url))
            .header("origin", "https://evil.example")
            .header("cookie", cookie(&session))
            .form(&[
                ("technique", "T1547"),
                ("resolution", "reopen"),
                ("row", row_key.as_str()),
                ("action", "clear"),
                ("decision", "undecide"),
                ("signature", COVERAGE_SIGNATURE),
                ("platform", "windows"),
            ])
            .send()
            .await
            .expect("answered");
        assert_eq!(cross.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert_eq!(svs_writes().await, before);

    // the expectation's removal, last: the signature is no longer measured
    let undecided = decide("undecide", COVERAGE_SIGNATURE)
        .await
        .expect("answered");
    assert_eq!(location(&undecided), format!("{test_page}?done=undecide"));
    // settings set and cleared; excluded and included; kept, reopened, removed in bulk, kept in bulk;
    // undecided
    assert_eq!(svs_writes().await, audit + 9);
    assert_eq!(last_action(&stack).await, "remove_svs_expectation");
}
