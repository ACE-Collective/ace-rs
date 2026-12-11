use crate::common::*;

use ace_gui::alert::{AlertWorkFragment, WorkPanel, span};
use ace_service::{AlertWork, ModuleTime, WorkTask};

fn task(id: i64, module: &str, value: &str, state: &str, for_seconds: i64) -> WorkTask {
    WorkTask {
        id,
        module: module.to_owned(),
        kind: "fqdn".to_owned(),
        value: value.to_owned(),
        state: state.to_owned(),
        for_seconds,
        runs_in_seconds: (state == "delayed").then_some(90),
        lease_owner: (state == "running").then(|| "parsers/7".to_owned()),
        attempts: if state == "delayed" { 2 } else { 1 },
    }
}

#[test]
fn a_span_reads_as_a_person_reads_it() {
    assert_eq!(span(-3), "0s");
    assert_eq!(span(45), "45s");
    assert_eq!(span(663), "11m 3s");
    assert_eq!(span(7500), "2h 5m");
    assert_eq!(span(273_600), "3d 4h");
}

/// A running analysis: how long it has run, the counts, each task with its module, observable,
/// state, time in it and detail, escaped, and how many aren't listed; and a finished one: how long it
/// took, the first pass's time once there's been more than one, and the modules that ran longest.
#[test]
fn the_panel_draws_the_work_and_the_times() {
    let running = AlertWork {
        queued: 30,
        delayed: 1,
        running: 1,
        failed: 2,
        tasks: vec![
            task(1, "rdap_analyzer", "evil.example.com", "running", 30),
            task(2, "file_type", "<b>x</b>", "queued", 663),
            task(3, "splunk_api", "evil.example.com", "delayed", 120),
        ],
        running_for_seconds: Some(250),
        first_claim_seconds: Some(130),
        ..AlertWork::default()
    };
    let panel = WorkPanel::of(&running);
    assert!(panel.shown && panel.active);
    // the pass's wall-clock time, with the wait for its first task said apart
    assert_eq!(
        panel.headline,
        "running for 2m 0s, after waiting 2m 10s for the first task · 1 running · 30 queued · \
             1 delayed · 2 failed"
    );
    // nothing claimed yet: it's all waiting; a short wait isn't named
    let waiting = WorkPanel::of(&AlertWork {
        queued: 1,
        running_for_seconds: Some(663),
        ..AlertWork::default()
    });
    assert_eq!(
        waiting.headline,
        "waiting 11m 3s for the first task to start · 1 queued"
    );
    let quick = WorkPanel::of(&AlertWork {
        running: 1,
        running_for_seconds: Some(40),
        first_claim_seconds: Some(9),
        ..AlertWork::default()
    });
    assert_eq!(quick.headline, "running for 40s · 1 running");
    assert_eq!(panel.more, 29);
    let html = AlertWorkFragment { work: panel }.render().expect("draws");
    assert!(
        html.starts_with(r#"<section id="alert-work" class="alert-work">"#),
        "{html}"
    );
    assert!(html.contains("<details class=\"section\" open>"), "{html}");
    assert!(html.contains("<td>rdap_analyzer</td><td>fqdn evil.example.com</td><td>running</td><td class=\"nowrap\">30s</td><td class=\"muted\">on parsers/7</td>"), "{html}");
    assert!(
        html.contains(
            "<td>fqdn &#60;b&#62;x&#60;/b&#62;</td><td>queued</td><td class=\"nowrap\">11m 3s</td>"
        ),
        "{html}"
    );
    assert!(html.contains("runs again in 1m 30s, attempt 2"), "{html}");
    assert!(html.contains("29 more not listed."), "{html}");

    let finished = AlertWork {
        failed: 1,
        last_pass_seconds: Some(70),
        first_pass_seconds: Some(100),
        first_claim_seconds: Some(5),
        completed_passes: 2,
        slowest: vec![
            ModuleTime {
                module: "rdap_analyzer".to_owned(),
                seconds: 12.5,
                runs: 2,
            },
            ModuleTime {
                module: "yara_scanner_v3_4".to_owned(),
                seconds: 75.0,
                runs: 1,
            },
        ],
        ..AlertWork::default()
    };
    let panel = WorkPanel::of(&finished);
    assert!(panel.shown && !panel.active);
    assert_eq!(
        panel.headline,
        "analyzed in 1m 10s · first analyzed in 1m 40s · 1 failed"
    );
    let html = AlertWorkFragment { work: panel }.render().expect("draws");
    assert!(
        html.contains("<details class=\"section\">"),
        "closed once it's done: {html}"
    );
    assert!(html.contains("<th>Run time, all runs</th>"), "{html}");
    assert!(html.contains("runs overlap"), "{html}");
    // the alert that waited 18 minutes for a ruleset: its 19m 21s is mostly the wait
    let stuck = WorkPanel::of(&AlertWork {
        last_pass_seconds: Some(1161),
        first_claim_seconds: Some(1082),
        completed_passes: 1,
        ..AlertWork::default()
    });
    assert_eq!(
        stuck.headline,
        "analyzed in 1m 19s, after waiting 18m 2s for the first task"
    );
    assert!(
        html.contains("<td>rdap_analyzer</td><td class=\"nowrap\">12.5s</td><td>2</td>"),
        "{html}"
    );
    assert!(
        html.contains("<td>yara_scanner_v3_4</td><td class=\"nowrap\">1m 15s</td><td>1</td>"),
        "{html}"
    );

    // one pass: no first-pass time, which would say the same
    let once = WorkPanel::of(&AlertWork {
        last_pass_seconds: Some(70),
        first_pass_seconds: Some(71),
        completed_passes: 1,
        ..AlertWork::default()
    });
    assert_eq!(once.headline, "analyzed in 1m 10s");
    // nothing on record: nothing drawn, but the section is there for the stream to fill
    let html = AlertWorkFragment {
        work: WorkPanel::of(&AlertWork::default()),
    }
    .render()
    .expect("draws");
    assert_eq!(
        html.trim(),
        "<section id=\"alert-work\" class=\"alert-work\">\n</section>".trim()
    );
}

/// Through the server: the page draws the panel; its stream, opened with the page's versions, is
/// quiet until a queued task is claimed, which no result lands for, and the next heartbeat sends the
/// panel with the task running; once the pass completes it sends how long it took and stops
/// reading the work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_stream_sends_the_panel_when_a_task_is_claimed() {
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_millis(200),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let db = stack.test_db.db();
    sqlx::query(
        "UPDATE analysis.roots SET pass = 1, completed_pass = 0,
                 pass_started_at = now() - interval '30 seconds' WHERE id = $1",
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("a pass running");
    let task: i64 = sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, input_hashes)
             VALUES ($1, $2, 'file_type', 'queued', '{}') RETURNING id",
    )
    .bind(root)
    .bind(fqdn.0)
    .fetch_one(db.pool())
    .await
    .expect("a queued task");
    let session = session_of(&stack, "alice").await;
    let page = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(
            "<strong>Analysis</strong> waiting 30s for the first task to start · 1 queued"
        ),
        "{page}"
    );
    assert!(page.contains("<td>file_type</td><td>fqdn www.example.com</td><td>queued</td>"));

    let version = stack.page_version(root, &session).await;
    let work = stack.page_work(root, &session).await;
    let mut stream = stack
        .open_stream(
            &format!("/alerts/{root}/live?v={version}&w={work}"),
            &session,
        )
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    let within = std::time::Duration::from_secs(10);
    // the page's panel, and only its times move on a heartbeat while it runs
    let (moved, sent) = read_event(&mut stream, within, r#"id="alert-work""#).await;
    assert!(
        !sent.contains("alert-tree"),
        "the tree is the page's: {sent}"
    );
    assert!(moved.contains("<td>queued</td>"), "{moved}");

    sqlx::query(
        "UPDATE queue.tasks SET state = 'running', lease_owner = 'parsers/7',
                 claimed_at = (SELECT pass_started_at + interval '30 seconds'
                               FROM analysis.roots WHERE id = root_id),
                 lease_expires_at = now() + interval '60 seconds' WHERE id = $1",
    )
    .bind(task)
    .execute(db.pool())
    .await
    .expect("claims it");
    let (claimed, _) = read_event(&mut stream, within, "on parsers/7").await;
    assert!(claimed.contains("<td>running</td>"), "{claimed}");
    assert!(claimed.contains("1 running"), "{claimed}");

    // the core ends the task and its pass in one transaction (`finish_ended`, then
    // `check_completion`), so no heartbeat sees one without the other
    let mut tx = db.begin().await.expect("begins");
    sqlx::query(
        "UPDATE queue.tasks SET state = 'done', lease_owner = NULL, lease_expires_at = NULL,
                 run_seconds = 0.5, runs = 1 WHERE id = $1",
    )
    .bind(task)
    .execute(tx.conn())
    .await
    .expect("ends it");
    sqlx::query(
            "INSERT INTO queue.root_completions (root_id, pass, completed_at)
             SELECT id, 1, pass_started_at + interval '45 seconds' FROM analysis.roots WHERE id = $1",
        )
        .bind(root)
        .execute(tx.conn())
        .await
        .expect("completes the pass");
    sqlx::query("UPDATE analysis.roots SET completed_pass = 1 WHERE id = $1")
        .bind(root)
        .execute(tx.conn())
        .await
        .expect("ends the pass");
    tx.commit().await.expect("commits");
    let (done, _) = read_event(&mut stream, within, "analyzed in").await;
    assert!(
        done.contains(
            "<strong>Analysis</strong> analyzed in 15s, after waiting 30s for the first task"
        ),
        "{done}"
    );
    assert!(
        done.contains("<td>file_type</td><td class=\"nowrap\">0.5s</td><td>1</td>"),
        "{done}"
    );
    // done, so the heartbeats read it no more and send only themselves: three of them, which
    // span two whole heartbeats after the done panel. Counted, not timed, so a slow stack
    // makes this wait longer rather than read too few (issue #49)
    // hang guard: three heartbeats come within a second; a minute only keeps a stream that sends
    // none from hanging the run
    let (quiet, _) = read_stream(&mut stream, std::time::Duration::from_secs(60), |text| {
        text.matches(": heartbeat\n").count() >= 3
    })
    .await;
    assert!(!quiet.contains("datastar-patch-elements"), "{quiet}");
    assert!(quiet.matches(": heartbeat\n").count() >= 3, "{quiet}");
}
