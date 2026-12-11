//! Integration tests for SQS task, action and command delivery beside the lease API (PLAN.md 8.6).
//!
//! Offline tests run against an in-process AWS JSON-1.0 SQS protocol server (so `make test`
//! reaches nothing outside the machine). `sqs_delivery_against_aws_emulator` runs the full flow
//! against AWS Emulator's real SQS service when `ACE_RS_TEST_SQS_EMULATOR_ENDPOINT` is set.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ace_core::actions::{ActionCatalog, ActionWorker, NewRemediation, queue_remediation};
use ace_core::commands::{CommandWorker, NewCommand, enqueue as enqueue_command};
use ace_core::queue::{self, Worker};
use ace_core::sqs::{DeliveryMessage, SqsDispatcher, SqsQueues, SqsSettings, testing::TestSqs};
use ace_core::testing::TestDb;
use ace_results::ObservableKind;
use ace_sdk::actions::{ActionKind, ActionSpec, RemediationAction};
use ace_store::aws::Access;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::common::root_with;

#[derive(Debug, Clone)]
struct RecordedEntry {
    queue_url: String,
    body: String,
    delay_remaining_secs: i32,
}

#[derive(Default)]
struct FakeSqsState {
    received: Vec<RecordedEntry>,
    fail_next_batch: bool,
    fail_entry_ids: Vec<String>,
}

async fn handle_sqs(
    State(state): State<Arc<Mutex<FakeSqsState>>>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let target = headers
        .get("x-amz-target")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !target.ends_with("SendMessageBatch") {
        return (
            StatusCode::BAD_REQUEST,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/x-amz-json-1.0",
            )],
            json!({"__type": "InvalidAction", "message": format!("unsupported {target}")})
                .to_string(),
        );
    }
    let payload: Value = serde_json::from_slice(&body).expect("valid JSON request");
    let queue_url = payload["QueueUrl"].as_str().unwrap_or_default().to_owned();
    let entries = payload["Entries"].as_array().cloned().unwrap_or_default();

    let mut guard = state.lock().expect("lock");
    if guard.fail_next_batch {
        guard.fail_next_batch = false;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/x-amz-json-1.0",
            )],
            json!({"__type": "InternalError", "message": "simulated SQS outage"}).to_string(),
        );
    }

    let fail_ids = std::mem::take(&mut guard.fail_entry_ids);
    let mut successful = Vec::new();
    let mut failed = Vec::new();
    for entry in entries {
        let id = entry["Id"].as_str().unwrap_or_default().to_owned();
        if fail_ids.contains(&id) {
            failed.push(json!({
                "Id": id,
                "SenderFault": false,
                "Code": "ServiceUnavailable",
                "Message": "simulated entry failure",
            }));
            continue;
        }
        let msg_body = entry["MessageBody"].as_str().unwrap_or_default().to_owned();
        let delay = entry["DelaySeconds"].as_i64().unwrap_or(0) as i32;
        guard.received.push(RecordedEntry {
            queue_url: queue_url.clone(),
            body: msg_body,
            delay_remaining_secs: delay,
        });
        successful.push(json!({
            "Id": id,
            "MessageId": format!("msg-{id}"),
            "MD5OfMessageBody": "d41d8cd98f00b204e9800998ecf8427e",
        }));
    }
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/x-amz-json-1.0",
        )],
        json!({
            "Successful": successful,
            "Failed": failed,
        })
        .to_string(),
    )
}

async fn start_fake_sqs() -> (
    String,
    Arc<Mutex<FakeSqsState>>,
    tokio::task::JoinHandle<()>,
) {
    let state = Arc::new(Mutex::new(FakeSqsState::default()));
    let app = Router::new()
        .route("/", post(handle_sqs))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake SQS");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("fake SQS stopped: {e}");
        }
    });
    (format!("http://{addr}"), state, task)
}

fn static_access() -> Access {
    Access::from_parts(
        Some("test".to_owned()),
        Some("test".to_owned()),
        Some("us-east-1".to_owned()),
        ("KEY", "SECRET"),
    )
    .expect("access")
}

/// PLAN.md 8.6: committed tasks, actions and commands deliver to their target queues, duplicate
/// delivery claims each item only once, missing/failed messages are resent by the sweep, and
/// delays split cleanly at SQS's 15-minute `DelaySeconds` cap vs. Postgres `run_after`.
#[tokio::test]
async fn sqs_delivery_claims_once_sweeps_missing_and_splits_delays_at_15_minutes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (endpoint, state, _server) = start_fake_sqs().await;

    let parsers_q = format!("{endpoint}/000000000000/parsers");
    let actions_q = format!("{endpoint}/000000000000/actions");
    let commands_q = format!("{endpoint}/000000000000/commands");

    let settings = SqsSettings {
        endpoint: Some(endpoint),
        access: static_access(),
        queues: SqsQueues {
            modules: BTreeMap::from([("file_type".to_owned(), parsers_q.clone())]),
            module_pools: BTreeMap::new(),
            actions: BTreeMap::new(),
            default_actions_queue: Some(actions_q.clone()),
            commands_queue: Some(commands_q.clone()),
            scans: BTreeMap::new(),
        },
        resend_after: Duration::from_secs(300),
    };
    let dispatcher = SqsDispatcher::new(db.clone(), &settings)
        .await
        .expect("dispatcher");

    const MAILBOX_SPEC: ActionSpec = ActionSpec::new(
        ActionKind::Remediation,
        "mailbox",
        "Mailbox",
        "test remediation",
        "email_delivery",
    );
    let catalog = ActionCatalog::new(&[&MAILBOX_SPEC]).expect("catalog");

    // 1. Commit a task, an action and a command; deliver_once sends each to its target queue.
    let (root, obs) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "a.example.com")]).await;
    let actor = json!({"kind": "user", "id": "alice"});
    let mut tx = db.begin().await.expect("tx");
    let task_id = queue::enqueue(&mut tx, root, obs[0], "file_type")
        .await
        .expect("enqueue")
        .expect("new task");
    let action_id = queue_remediation(
        &mut tx,
        &catalog,
        &NewRemediation {
            handler: "mailbox",
            observable_type: "email_delivery",
            observable_value: "<msg@example>|user@example",
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("enqueue action");
    let argv = vec!["--version".to_owned()];
    let command_id = enqueue_command(
        &mut tx,
        &NewCommand {
            argv: &argv,
            command: "--version",
            timeout_seconds: 30,
            started_by: &actor,
            user_id: None,
            username: "alice",
        },
    )
    .await
    .expect("enqueue command");
    tx.commit().await.expect("commit");

    let report = dispatcher.deliver_once().await.expect("deliver_once");
    assert_eq!(report.tasks_sent, 1);
    assert_eq!(report.actions_sent, 1);
    assert_eq!(report.commands_sent, 1);
    assert_eq!(report.failed, 0);

    // Second pass immediately sends nothing (sqs_sent_at is fresh).
    let quiet = dispatcher.deliver_once().await.expect("quiet pass");
    assert_eq!(quiet.total_sent(), 0);

    let sent = state.lock().expect("lock").received.clone();
    assert_eq!(sent.len(), 3);
    let task_msg: DeliveryMessage =
        serde_json::from_str(&sent.iter().find(|e| e.queue_url == parsers_q).unwrap().body)
            .expect("task msg");
    assert_eq!(
        task_msg,
        DeliveryMessage::Task {
            id: task_id.0,
            root_id: root,
            module: "file_type".to_owned(),
            report_token: None,
            input: None,
        }
    );
    let action_msg: DeliveryMessage =
        serde_json::from_str(&sent.iter().find(|e| e.queue_url == actions_q).unwrap().body)
            .expect("action msg");
    assert_eq!(
        action_msg,
        DeliveryMessage::Action {
            id: action_id,
            action_kind: "remediation".to_owned(),
            handler: "mailbox".to_owned(),
        }
    );
    let cmd_msg: DeliveryMessage = serde_json::from_str(
        &sent
            .iter()
            .find(|e| e.queue_url == commands_q)
            .unwrap()
            .body,
    )
    .expect("cmd msg");
    assert_eq!(cmd_msg, DeliveryMessage::Command { id: command_id });

    // 2. Duplicate delivery: each item is claimed once by its worker, second claim returns None.
    let task_worker = Worker::new(
        db.clone(),
        "lambda-parser-1",
        vec!["file_type".to_owned()],
        Duration::from_secs(60),
    );
    let first_task = task_worker
        .claim_by_id(task_id)
        .await
        .expect("claim 1")
        .expect("claimed once");
    assert_eq!(first_task.id, task_id);
    assert!(
        task_worker
            .claim_by_id(task_id)
            .await
            .expect("claim 2")
            .is_none(),
        "duplicate SQS task delivery must not claim twice"
    );

    let handlers = vec![(ActionKind::Remediation, "mailbox".to_owned())];
    let action_worker = ActionWorker::new(
        db.clone(),
        "lambda-action-1",
        Duration::from_secs(60),
        catalog,
    );
    let first_action = action_worker
        .claim_by_id(action_id, &handlers)
        .await
        .expect("action claim 1")
        .expect("action claimed once");
    assert_eq!(first_action.id, action_id);
    assert!(
        action_worker
            .claim_by_id(action_id, &handlers)
            .await
            .expect("action claim 2")
            .is_none(),
        "duplicate SQS action delivery must not claim twice"
    );

    let cmd_worker = CommandWorker::new(db.clone(), "lambda-cmd-1", Duration::from_secs(60));
    let first_cmd = cmd_worker
        .claim_by_id(command_id)
        .await
        .expect("cmd claim 1")
        .expect("cmd claimed once");
    assert_eq!(first_cmd.id, command_id);
    assert!(
        cmd_worker
            .claim_by_id(command_id)
            .await
            .expect("cmd claim 2")
            .is_none(),
        "duplicate SQS command delivery must not claim twice"
    );

    // 3. DelaySeconds (<= 15m) vs. Postgres run_after (> 15m) split.
    state.lock().expect("lock").received.clear();
    let (root2, obs2) = root_with(
        db,
        "analysis",
        &[
            (ObservableKind::Fqdn, "short.example.com"),
            (ObservableKind::Fqdn, "long.example.com"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let short_task = queue::enqueue(&mut tx, root2, obs2[0], "file_type")
        .await
        .expect("enqueue short")
        .expect("short");
    let long_task = queue::enqueue(&mut tx, root2, obs2[1], "file_type")
        .await
        .expect("enqueue long")
        .expect("long");
    let before_5m = std::time::Instant::now();
    sqlx::query(
        "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '5 minutes'
         WHERE id = $1",
    )
    .bind(short_task.0)
    .execute(tx.conn())
    .await
    .expect("delay 5m");
    sqlx::query(
        "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '20 minutes'
         WHERE id = $1",
    )
    .bind(long_task.0)
    .execute(tx.conn())
    .await
    .expect("delay 20m");
    tx.commit().await.expect("commit");

    let delay_report = dispatcher.deliver_once().await.expect("delay pass");
    assert_eq!(
        delay_report.tasks_sent, 1,
        "only the 5m delay should be sent; 20m stays in Postgres"
    );
    {
        let sent = &state.lock().expect("lock").received;
        assert_eq!(sent.len(), 1);
        let msg: DeliveryMessage = serde_json::from_str(&sent[0].body).expect("msg");
        assert_eq!(
            msg,
            DeliveryMessage::Task {
                id: short_task.0,
                root_id: root2,
                module: "file_type".to_owned(),
                report_token: None,
                input: None,
            }
        );
        let allowance = before_5m.elapsed().as_secs() as i32 + 2;
        assert!(
            sent[0].delay_remaining_secs >= 300 - allowance && sent[0].delay_remaining_secs <= 300,
            "expected DelaySeconds within 300 - {allowance}..=300, got {}",
            sent[0].delay_remaining_secs
        );
    }
    let long_sent_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT sqs_sent_at FROM queue.tasks WHERE id = $1")
            .bind(long_task.0)
            .fetch_one(db.pool())
            .await
            .expect("read long_task");
    assert!(
        long_sent_at.is_none(),
        ">15m task must remain unsent in Postgres"
    );

    // Once the 20m delay moves inside the 15m window (e.g. 2m remaining), the sweep sends it.
    state.lock().expect("lock").received.clear();
    let before_2m = std::time::Instant::now();
    sqlx::query("UPDATE queue.tasks SET run_after = now() + interval '2 minutes' WHERE id = $1")
        .bind(long_task.0)
        .execute(db.pool())
        .await
        .expect("advance long_task");
    let released = dispatcher.deliver_once().await.expect("sweep 2m");
    assert_eq!(released.tasks_sent, 1);
    {
        let sent = &state.lock().expect("lock").received;
        assert_eq!(sent.len(), 1);
        let allowance = before_2m.elapsed().as_secs() as i32 + 2;
        assert!(
            sent[0].delay_remaining_secs >= 120 - allowance && sent[0].delay_remaining_secs <= 120,
            "expected DelaySeconds within 120 - {allowance}..=120, got {}",
            sent[0].delay_remaining_secs
        );
    }

    // 4. Missing-message sweep:
    // (a) Simulate SQS batch entry failure on a new task -> sqs_sent_at stays NULL -> next sweep sends it.
    state.lock().expect("lock").received.clear();
    state.lock().expect("lock").fail_entry_ids = vec!["m0".to_owned()];
    let (root3, obs3) = root_with(
        db,
        "analysis",
        &[(ObservableKind::Fqdn, "miss.example.com")],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let miss_task = queue::enqueue(&mut tx, root3, obs3[0], "file_type")
        .await
        .expect("enqueue miss")
        .expect("miss");
    tx.commit().await.expect("commit");

    let failed_pass = dispatcher.deliver_once().await.expect("failed pass");
    assert_eq!(failed_pass.tasks_sent, 0);
    assert_eq!(failed_pass.failed, 1);
    let retried_pass = dispatcher.deliver_once().await.expect("retried pass");
    assert_eq!(retried_pass.tasks_sent, 1);
    assert_eq!(retried_pass.failed, 0);

    // (b) Message went missing AFTER sqs_sent_at was stamped: age both sqs_sent_at and run_after
    // past `resend_after` (300 s) without claiming -> sweep resends it.
    state.lock().expect("lock").received.clear();
    sqlx::query(
        "UPDATE queue.tasks
         SET sqs_sent_at = now() - interval '10 minutes',
             run_after = now() - interval '10 minutes'
         WHERE id = $1",
    )
    .bind(miss_task.0)
    .execute(db.pool())
    .await
    .expect("age sqs_sent_at");
    let resent = dispatcher.deliver_once().await.expect("resend pass");
    assert_eq!(resent.tasks_sent, 1);
    {
        let sent = &state.lock().expect("lock").received;
        assert_eq!(sent.len(), 1);
        let resent_msg: DeliveryMessage = serde_json::from_str(&sent[0].body).expect("resent msg");
        assert_eq!(
            resent_msg,
            DeliveryMessage::Task {
                id: miss_task.0,
                root_id: root3,
                module: "file_type".to_owned(),
                report_token: None,
                input: None,
            }
        );
    }

    // 5. Trigger check: claiming then delaying a task clears sqs_sent_at so it is delivered again.
    let claimed_miss = task_worker
        .claim_by_id(miss_task)
        .await
        .expect("claim miss")
        .expect("claimed");
    assert_eq!(claimed_miss.id, miss_task);
    task_worker
        .delay(miss_task, Duration::from_secs(60), &json!({"step": 1}))
        .await
        .expect("delay miss");
    let reset_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT sqs_sent_at FROM queue.tasks WHERE id = $1")
            .bind(miss_task.0)
            .fetch_one(db.pool())
            .await
            .expect("read reset");
    assert!(
        reset_at.is_none(),
        "delaying a claimed task must clear sqs_sent_at via trigger"
    );
}

/// PLAN.md 8.6: background `SqsDispatcher::run` wakes on Postgres commit NOTIFY and delivers a
/// committed task without waiting for the long sweep interval, then stops cleanly on cancel.
#[tokio::test]
async fn sqs_dispatcher_run_wakes_on_commit_notify_and_stops_cleanly() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (endpoint, state, _server) = start_fake_sqs().await;
    let parsers_q = format!("{endpoint}/000000000000/parsers");

    let settings = SqsSettings {
        endpoint: Some(endpoint),
        access: static_access(),
        queues: SqsQueues {
            modules: BTreeMap::from([("file_type".to_owned(), parsers_q)]),
            ..SqsQueues::default()
        },
        resend_after: Duration::from_secs(300),
    };
    let dispatcher = SqsDispatcher::new(db.clone(), &settings)
        .await
        .expect("dispatcher");
    let stop = CancellationToken::new();
    // Long sweep interval so delivery proves LISTEN/NOTIFY woke the dispatcher immediately.
    let runner = tokio::spawn(dispatcher.run(Duration::from_secs(300), stop.clone()));

    let (root, obs) = root_with(
        db,
        "analysis",
        &[(ObservableKind::Fqdn, "wake.example.com")],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let task_id = queue::enqueue(&mut tx, root, obs[0], "file_type")
        .await
        .expect("enqueue")
        .expect("new");
    tx.commit().await.expect("commit");

    let started = std::time::Instant::now();
    loop {
        if !state.lock().expect("lock").received.is_empty() {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "dispatcher did not deliver on commit NOTIFY"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let body = state.lock().expect("lock").received[0].body.clone();
    let msg: DeliveryMessage = serde_json::from_str(&body).expect("msg");
    assert_eq!(
        msg,
        DeliveryMessage::Task {
            id: task_id.0,
            root_id: root,
            module: "file_type".to_owned(),
            report_token: None,
            input: None,
        }
    );

    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), runner)
        .await
        .expect("dispatcher stopped")
        .expect("dispatcher did not panic");
}

/// PLAN.md 8.6 live Done check against AWS Emulator's real SQS service.
/// Runs when `ACE_RS_TEST_SQS_EMULATOR_ENDPOINT` is set; skipped cleanly during offline `make test`.
#[tokio::test]
async fn sqs_delivery_against_aws_emulator() {
    let Ok(endpoint) = std::env::var("ACE_RS_TEST_SQS_EMULATOR_ENDPOINT") else {
        eprintln!(
            "skipping sqs_delivery_against_aws_emulator: ACE_RS_TEST_SQS_EMULATOR_ENDPOINT not set"
        );
        return;
    };
    if endpoint.trim().is_empty() {
        return;
    }

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let access = Access::from_parts(
        None,
        None,
        std::env::var("AWS_REGION")
            .ok()
            .or_else(|| Some("us-east-1".to_owned())),
        ("ACE_RS_SQS_ACCESS_KEY", "ACE_RS_SQS_SECRET_KEY"),
    )
    .expect("access");
    let test_sqs = TestSqs::new(&endpoint, &access).await.expect("test sqs");
    let q_name = format!("ace-rs-test-{}", uuid::Uuid::new_v4().simple());
    let queue_url = test_sqs.create_queue(&q_name).await.expect("create queue");

    let settings = SqsSettings {
        endpoint: Some(endpoint),
        access,
        queues: SqsQueues {
            modules: BTreeMap::from([("file_type".to_owned(), queue_url.clone())]),
            ..SqsQueues::default()
        },
        resend_after: Duration::from_secs(300),
    };
    let dispatcher = SqsDispatcher::new(db.clone(), &settings)
        .await
        .expect("dispatcher");

    // 1. Commit a task, deliver to AWS Emulator SQS, receive, and claim once on duplicate delivery.
    let (root, obs) = root_with(db, "analysis", &[(ObservableKind::Fqdn, "emu.example.com")]).await;
    let mut tx = db.begin().await.expect("tx");
    let task_id = queue::enqueue(&mut tx, root, obs[0], "file_type")
        .await
        .expect("enqueue")
        .expect("new");
    tx.commit().await.expect("commit");

    let sent = dispatcher.deliver_once().await.expect("deliver");
    assert_eq!(sent.tasks_sent, 1);

    let msgs = test_sqs.receive_all(&queue_url, 10).await.expect("receive");
    assert_eq!(msgs.len(), 1);
    let parsed: DeliveryMessage = serde_json::from_str(&msgs[0].0).expect("parse msg");
    assert_eq!(
        parsed,
        DeliveryMessage::Task {
            id: task_id.0,
            root_id: root,
            module: "file_type".to_owned(),
            report_token: None,
            input: None,
        }
    );
    if let Some(handle) = &msgs[0].1 {
        test_sqs
            .delete_message(&queue_url, handle)
            .await
            .expect("delete");
    }

    let worker = Worker::new(
        db.clone(),
        "lambda-emu-1",
        vec!["file_type".to_owned()],
        Duration::from_secs(60),
    );
    let claimed = worker
        .claim_by_id(task_id)
        .await
        .expect("claim 1")
        .expect("claimed");
    assert_eq!(claimed.id, task_id);
    assert!(
        worker
            .claim_by_id(task_id)
            .await
            .expect("claim 2")
            .is_none(),
        "duplicate delivery must not claim twice"
    );

    // 2. Missing message resent by sweep: drop from SQS without claiming, age sqs_sent_at/run_after.
    let (root2, obs2) = root_with(
        db,
        "analysis",
        &[(ObservableKind::Fqdn, "lost.example.com")],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let lost_task = queue::enqueue(&mut tx, root2, obs2[0], "file_type")
        .await
        .expect("enqueue lost")
        .expect("lost");
    tx.commit().await.expect("commit");

    assert_eq!(
        dispatcher
            .deliver_once()
            .await
            .expect("send lost")
            .tasks_sent,
        1
    );
    let lost_msgs = test_sqs
        .receive_all(&queue_url, 10)
        .await
        .expect("receive lost");
    assert_eq!(lost_msgs.len(), 1);
    if let Some(handle) = &lost_msgs[0].1 {
        test_sqs
            .delete_message(&queue_url, handle)
            .await
            .expect("drop lost message");
    }

    sqlx::query(
        "UPDATE queue.tasks
         SET sqs_sent_at = now() - interval '10 minutes',
             run_after = now() - interval '10 minutes'
         WHERE id = $1",
    )
    .bind(lost_task.0)
    .execute(db.pool())
    .await
    .expect("age lost task");
    assert_eq!(
        dispatcher
            .deliver_once()
            .await
            .expect("sweep resend")
            .tasks_sent,
        1
    );
    let resent_msgs = test_sqs
        .receive_all(&queue_url, 10)
        .await
        .expect("receive resent");
    assert_eq!(resent_msgs.len(), 1);
    let resent_parsed: DeliveryMessage =
        serde_json::from_str(&resent_msgs[0].0).expect("parse resent");
    assert_eq!(
        resent_parsed,
        DeliveryMessage::Task {
            id: lost_task.0,
            root_id: root2,
            module: "file_type".to_owned(),
            report_token: None,
            input: None,
        }
    );
    if let Some(handle) = &resent_msgs[0].1 {
        test_sqs
            .delete_message(&queue_url, handle)
            .await
            .expect("delete resent");
    }
    let _ = worker.claim_by_id(lost_task).await.expect("claim lost");

    // 3. 15-minute DelaySeconds vs. Postgres run_after split against AWS Emulator SQS.
    let (root3, obs3) = root_with(
        db,
        "analysis",
        &[
            (ObservableKind::Fqdn, "delay5.example.com"),
            (ObservableKind::Fqdn, "delay20.example.com"),
        ],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let delay5 = queue::enqueue(&mut tx, root3, obs3[0], "file_type")
        .await
        .expect("enqueue 5m")
        .expect("5m");
    let delay20 = queue::enqueue(&mut tx, root3, obs3[1], "file_type")
        .await
        .expect("enqueue 20m")
        .expect("20m");
    sqlx::query(
        "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '5 minutes'
         WHERE id = $1",
    )
    .bind(delay5.0)
    .execute(tx.conn())
    .await
    .expect("delay 5m");
    sqlx::query(
        "UPDATE queue.tasks SET state = 'delayed', run_after = now() + interval '20 minutes'
         WHERE id = $1",
    )
    .bind(delay20.0)
    .execute(tx.conn())
    .await
    .expect("delay 20m");
    tx.commit().await.expect("commit");

    let split_report = dispatcher.deliver_once().await.expect("delay split");
    assert_eq!(split_report.tasks_sent, 1, "only 5m delay sent to SQS");
    assert!(
        test_sqs
            .delayed_count(&queue_url)
            .await
            .expect("delayed attr")
            >= 1,
        "AWS Emulator SQS should hold the 5m delayed message"
    );
    let visible_now = test_sqs
        .receive_all(&queue_url, 10)
        .await
        .expect("receive visible");
    assert!(
        visible_now.is_empty(),
        "5m delayed message must not be immediately visible"
    );
    let delay20_sent: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT sqs_sent_at FROM queue.tasks WHERE id = $1")
            .bind(delay20.0)
            .fetch_one(db.pool())
            .await
            .expect("read delay20");
    assert!(delay20_sent.is_none(), "20m delay must stay in Postgres");

    // Once the 20m task becomes due, the sweep sends it with DelaySeconds = 0 and it is visible.
    sqlx::query("UPDATE queue.tasks SET run_after = now() - interval '1 second' WHERE id = $1")
        .bind(delay20.0)
        .execute(db.pool())
        .await
        .expect("make delay20 due");
    assert_eq!(
        dispatcher
            .deliver_once()
            .await
            .expect("deliver due 20m")
            .tasks_sent,
        1
    );
    let due_msgs = test_sqs
        .receive_all(&queue_url, 10)
        .await
        .expect("receive due");
    assert_eq!(due_msgs.len(), 1);
    let due_parsed: DeliveryMessage = serde_json::from_str(&due_msgs[0].0).expect("parse due");
    assert_eq!(
        due_parsed,
        DeliveryMessage::Task {
            id: delay20.0,
            root_id: root3,
            module: "file_type".to_owned(),
            report_token: None,
            input: None,
        }
    );

    test_sqs
        .delete_queue(&queue_url)
        .await
        .expect("cleanup queue");
}

#[tokio::test]
async fn sqs_scan_delivery_and_claim_by_id() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (endpoint, state, _server) = start_fake_sqs().await;
    let scanners_queue = format!("{endpoint}/000000000000/ace-rs-scanners");

    let pool = ace_core::api::PoolAccess::new(
        "scanners",
        "tok",
        vec![ace_sdk::scanners::pool_entry("phishkit")],
    );
    let settings = SqsSettings::from_lookup(&[pool], &|k| match k {
        "ACE_RS_SQS_QUEUE_SCANNERS" => Some(scanners_queue.clone()),
        "ACE_RS_SQS_ENDPOINT" => Some(endpoint.clone()),
        "ACE_RS_SQS_REGION" => Some("us-east-1".to_owned()),
        "ACE_RS_SQS_ACCESS_KEY" => Some("test".to_owned()),
        "ACE_RS_SQS_SECRET_KEY" => Some("test".to_owned()),
        _ => None,
    })
    .expect("settings")
    .expect("enabled");
    let dispatcher = SqsDispatcher::new(db.clone(), &settings)
        .await
        .expect("dispatcher");

    let (root, obs) = root_with(
        db,
        "correlation",
        &[(ObservableKind::Url, "https://scan-sqs.example/login")],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let task = queue::enqueue(&mut tx, root, obs[0], "phishkit_analyzer")
        .await
        .expect("enqueue")
        .expect("task");
    let mut locked = queue::lock_root(&mut tx, root).await.expect("lock");
    let scan_id = ace_core::scans::queue(
        &mut locked,
        task,
        &ace_sdk::scanners::ScanRequest::new("phishkit", Duration::from_secs(60))
            .arg("https://scan-sqs.example/login"),
    )
    .await
    .expect("queue scan");
    tx.commit().await.expect("commit");

    let report = dispatcher.deliver_once().await.expect("deliver scans");
    assert_eq!(report.scans_sent, 1);
    assert_eq!(report.failed, 0);
    {
        let sent = &state.lock().expect("lock").received;
        assert_eq!(sent.len(), 1);
        let msg: DeliveryMessage = serde_json::from_str(&sent[0].body).expect("parse scan msg");
        assert_eq!(
            msg,
            DeliveryMessage::Scan {
                id: scan_id,
                root_id: root,
                scanner: "phishkit".to_owned(),
            }
        );
    }

    // Second sweep sends nothing because sqs_sent_at is stamped.
    assert_eq!(
        dispatcher
            .deliver_once()
            .await
            .expect("second pass")
            .scans_sent,
        0
    );

    // ScanWorker::claim_by_id claims once and returns None on duplicate delivery.
    let worker = ace_core::scans::ScanWorker::new(db.clone(), "lambda-1", Duration::from_secs(30));
    let scanners = vec!["phishkit".to_owned()];
    let claimed = worker
        .claim_by_id(scan_id, &scanners)
        .await
        .expect("first claim");
    assert_eq!(claimed.as_ref().map(|s| s.id), Some(scan_id));
    assert!(
        worker
            .claim_by_id(scan_id, &scanners)
            .await
            .expect("duplicate claim")
            .is_none()
    );
}

/// Regression test (PLAN.md 8.6 / 8.11): if a worker claims and holds/delays a task while
/// `SqsDispatcher::deliver_once` is still waiting on `SendMessageBatch` before stamping
/// `sqs_sent_at`, the stale `UPDATE` must not clobber the new delayed state's `sqs_sent_at = NULL`.
#[tokio::test]
async fn deliver_once_does_not_clobber_sqs_sent_at_when_task_is_held_during_send() {
    use axum::Router;
    use axum::body::Bytes;
    use axum::http::StatusCode;
    use axum::routing::post;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicBool, Ordering};

    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (root, obs) = root_with(
        db,
        "analysis",
        &[(ObservableKind::Fqdn, "race.example.test")],
    )
    .await;
    let mut tx = db.begin().await.expect("tx");
    let task_id = queue::enqueue(&mut tx, root, obs[0], "xlmdeobfuscator")
        .await
        .expect("enqueue")
        .expect("task");
    tx.commit().await.expect("commit");

    let db_hook = db.clone();
    let held_once = std::sync::Arc::new(AtomicBool::new(false));
    let held_flag = held_once.clone();
    let router = Router::new().fallback(post(move |body: Bytes| {
        let db = db_hook.clone();
        let flag = held_flag.clone();
        async move {
            let payload: Value = serde_json::from_slice(&body).expect("json");
            let entries = payload["Entries"].as_array().cloned().unwrap_or_default();
            // Simulate a fast Lambda worker claiming and holding the task (moving run_after +
            // updated_at and clearing sqs_sent_at) before SqsDispatcher stamps sqs_sent_at.
            if !flag.swap(true, Ordering::AcqRel) {
                let worker = queue::Worker::new(
                    db.clone(),
                    "parsers/fast-lambda",
                    vec!["xlmdeobfuscator".to_owned()],
                    Duration::from_secs(30),
                );
                let claimed = worker
                    .claim_by_id(task_id)
                    .await
                    .expect("claim")
                    .expect("claimed");
                assert_eq!(claimed.id, task_id);
                worker
                    .hold(claimed.id, Duration::from_secs(2), None)
                    .await
                    .expect("hold");
            }
            let successful: Vec<Value> = entries
                .iter()
                .map(|e| {
                    json!({
                        "Id": e["Id"].as_str().unwrap_or("0"),
                        "MessageId": "m-race",
                        "MD5OfMessageBody": "00000000000000000000000000000000",
                    })
                })
                .collect();
            (
                StatusCode::OK,
                serde_json::to_string(&json!({ "Successful": successful, "Failed": [] }))
                    .expect("json"),
            )
        }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });

    let endpoint = format!("http://{addr}");
    let queue_url = format!("{endpoint}/000000000000/ace-rs-parsers");
    let pool = ace_core::api::PoolAccess::new("parsers", "tok", vec!["xlmdeobfuscator".to_owned()]);
    let settings = SqsSettings::from_lookup(&[pool], &|k| match k {
        "ACE_RS_SQS_QUEUE_PARSERS" => Some(queue_url.clone()),
        "ACE_RS_SQS_ENDPOINT" => Some(endpoint.clone()),
        "ACE_RS_SQS_REGION" => Some("us-east-1".to_owned()),
        "ACE_RS_SQS_ACCESS_KEY" => Some("test".to_owned()),
        "ACE_RS_SQS_SECRET_KEY" => Some("test".to_owned()),
        _ => None,
    })
    .expect("settings")
    .expect("enabled");
    let dispatcher = SqsDispatcher::new(db.clone(), &settings)
        .await
        .expect("dispatcher");

    let first = dispatcher.deliver_once().await.expect("first deliver");
    assert_eq!(first.tasks_sent, 1);
    assert!(held_once.load(Ordering::Acquire));

    // The newly held/delayed state must STILL have sqs_sent_at IS NULL so the next pass delivers
    // its delayed message immediately instead of waiting for resend_after (15–60s).
    let sent_is_null: bool =
        sqlx::query_scalar("SELECT sqs_sent_at IS NULL FROM queue.tasks WHERE id = $1")
            .bind(task_id.0)
            .fetch_one(db.pool())
            .await
            .expect("query sqs_sent_at");
    assert!(
        sent_is_null,
        "stale deliver_once clobbered sqs_sent_at on a task held/delayed mid-send"
    );

    let second = dispatcher.deliver_once().await.expect("second deliver");
    assert_eq!(second.tasks_sent, 1);

    server.abort();
}

/// Regression test for PLAN.md 8.11: when `SqsDispatcher` stamps `sqs_sent_at` on a row it just
/// sent to SQS, it holds a brief row lock. A fast consumer calling `claim_by_id` on the same
/// millisecond must wait for that lock (`FOR UPDATE`) rather than skipping the row
/// (`FOR UPDATE SKIP LOCKED`) and returning `None`, which would drop the SQS message and stall
/// the item until `resend_after`.
#[tokio::test]
async fn claim_by_id_waits_for_a_transient_row_lock_instead_of_dropping_the_claim() {
    const MAILBOX_SPEC: ActionSpec = ActionSpec::new(
        ActionKind::Remediation,
        "mailbox",
        "Mailbox",
        "test remediation",
        "email_delivery",
    );
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let catalog = ActionCatalog::new(&[&MAILBOX_SPEC]).expect("catalog");
    let (root, obs) = root_with(
        db,
        "analysis",
        &[(ObservableKind::Fqdn, "lock-race.example.test")],
    )
    .await;
    let actor = json!({"kind": "user", "id": "alice"});

    let mut tx = db.begin().await.expect("tx");
    let task_id = queue::enqueue(&mut tx, root, obs[0], "file_type")
        .await
        .expect("enqueue task")
        .expect("task");
    let action_id = queue_remediation(
        &mut tx,
        &catalog,
        &NewRemediation {
            handler: "mailbox",
            observable_type: "email_delivery",
            observable_value: "<lock-race@example>|user@example",
            action: RemediationAction::Remove,
            restore_key: None,
            requested_by: &actor,
            user: None,
        },
    )
    .await
    .expect("enqueue action");
    let argv = vec!["--version".to_owned()];
    let command_id = enqueue_command(
        &mut tx,
        &NewCommand {
            argv: &argv,
            command: "--version",
            timeout_seconds: 30,
            started_by: &actor,
            user_id: None,
            username: "alice",
        },
    )
    .await
    .expect("enqueue command");
    tx.commit().await.expect("commit");

    // Hold row locks on all three rows, as `SqsDispatcher` does while stamping `sqs_sent_at`.
    let mut lock_tx = db.begin().await.expect("lock tx");
    sqlx::query("UPDATE queue.tasks SET sqs_sent_at = now() WHERE id = $1")
        .bind(task_id.0)
        .execute(lock_tx.conn())
        .await
        .expect("lock task");
    sqlx::query("UPDATE queue.actions SET sqs_sent_at = now() WHERE id = $1")
        .bind(action_id)
        .execute(lock_tx.conn())
        .await
        .expect("lock action");
    sqlx::query("UPDATE queue.commands SET sqs_sent_at = now() WHERE id = $1")
        .bind(command_id)
        .execute(lock_tx.conn())
        .await
        .expect("lock command");

    let task_worker = Worker::new(
        db.clone(),
        "lambda-parser-lock",
        vec!["file_type".to_owned()],
        Duration::from_secs(60),
    );
    let action_worker = ActionWorker::new(
        db.clone(),
        "lambda-action-lock",
        Duration::from_secs(60),
        catalog,
    );
    let cmd_worker = CommandWorker::new(db.clone(), "lambda-cmd-lock", Duration::from_secs(60));

    let task_claim = tokio::spawn(async move { task_worker.claim_by_id(task_id).await });
    let action_claim = tokio::spawn(async move {
        action_worker
            .claim_by_id(
                action_id,
                &[(ActionKind::Remediation, "mailbox".to_owned())],
            )
            .await
    });
    let cmd_claim = tokio::spawn(async move { cmd_worker.claim_by_id(command_id).await });

    // Wait until all three claims are blocked on our row locks (or any exited early, which fails
    // under `FOR UPDATE SKIP LOCKED`).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let waiters: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(db.pool())
        .await
        .expect("pg_stat_activity");
        if waiters >= 3
            || task_claim.is_finished()
            || action_claim.is_finished()
            || cmd_claim.is_finished()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for claim_by_id calls to hit the row lock (waiters={waiters})"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Release the transient `sqs_sent_at` locks.
    lock_tx.commit().await.expect("release locks");

    let claimed_task = task_claim.await.expect("join task").expect("task claim");
    let claimed_action = action_claim
        .await
        .expect("join action")
        .expect("action claim");
    let claimed_cmd = cmd_claim.await.expect("join cmd").expect("cmd claim");

    assert_eq!(
        claimed_task.map(|t| t.id),
        Some(task_id),
        "task claim_by_id must wait for a transient row lock instead of returning None"
    );
    assert_eq!(
        claimed_action.map(|a| a.id),
        Some(action_id),
        "action claim_by_id must wait for a transient row lock instead of returning None"
    );
    assert_eq!(
        claimed_cmd.map(|c| c.id),
        Some(command_id),
        "command claim_by_id must wait for a transient row lock instead of returning None"
    );
}
