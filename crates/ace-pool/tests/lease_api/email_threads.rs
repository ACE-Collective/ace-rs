use super::common::*;

/// A core whose pools run the email logger and archive, which declares no read or write.
async fn logger_core() -> Core {
    let modules = ["email_logger", "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_brocess::logger::MANIFEST,
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config
        },
    )
    .await
}

fn logger_fixture(name: &str) -> std::path::PathBuf {
    ace_testkit::manifest_dir()
        .join("../../tools/ace3/dumps/fixtures/email_logger")
        .join(name)
}

/// brocess's thread store as ace3's dumps write it, in id order, without what the store makes of
/// the time it was written.
async fn thread_store(core: &Core) -> serde_json::Value {
    let pool = core.test_db.db().pool();
    let rows = |sql: &'static str| async move {
        sqlx::query_scalar::<_, serde_json::Value>(sql)
            .fetch_one(pool)
            .await
            .expect("reads the store")
    };
    serde_json::json!({
        "email_thread_message": rows(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
                 'thread_id', thread_id,
                 'thread_id_hash', upper(encode(thread_id_hash, 'hex')),
                 'message_id', message_id,
                 'message_id_hash', upper(encode(message_id_hash, 'hex')),
                 'in_reply_to', in_reply_to,
                 'normalized_subject', normalized_subject,
                 'normalized_subject_hash', upper(encode(normalized_subject_hash, 'hex')),
                 'from_address', from_address,
                 'from_domain', from_domain,
                 'direction', direction,
                 'message_date', to_char(message_date, 'YYYY-MM-DD HH24:MI:SS')) ORDER BY id),
                 '[]')
             FROM brocess.email_thread_message",
        )
        .await,
        "email_thread_domain": rows(
            "SELECT coalesce(jsonb_agg(jsonb_build_object(
                 'thread_id', thread_id,
                 'thread_id_hash', upper(encode(thread_id_hash, 'hex')),
                 'message_id_hash', upper(encode(message_id_hash, 'hex')),
                 'domain', domain,
                 'address', address,
                 'role', role,
                 'entry_hash', upper(encode(entry_hash, 'hex')),
                 'numseen', numseen) ORDER BY id), '[]')
             FROM brocess.email_thread_domain",
        )
        .await,
        "smtplog": rows(
            "SELECT coalesce(jsonb_agg(jsonb_build_array(
                 convert_from(source, 'UTF8'), convert_from(destination, 'UTF8'), numconnections)
                 ORDER BY source, destination), '[]')
             FROM brocess.smtplog",
        )
        .await,
    })
}

/// The same of a dump's `brocess_after`.
fn ace3_store(after: &serde_json::Value) -> serde_json::Value {
    let keep = |rows: &serde_json::Value, keys: &[&str]| -> Vec<serde_json::Value> {
        rows.as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                serde_json::Value::Object(
                    keys.iter()
                        .map(|k| ((*k).to_owned(), row[*k].clone()))
                        .collect(),
                )
            })
            .collect()
    };
    let mut smtplog: Vec<serde_json::Value> = after["smtplog"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| serde_json::json!([r[0], r[1], r[2]]))
        .collect();
    smtplog.sort_by_key(|r| r.to_string());
    serde_json::json!({
        "email_thread_message": keep(&after["email_thread_message"], &[
            "thread_id", "thread_id_hash", "message_id", "message_id_hash", "in_reply_to",
            "normalized_subject", "normalized_subject_hash", "from_address", "from_domain",
            "direction", "message_date",
        ]),
        "email_thread_domain": keep(&after["email_thread_domain"], &[
            "thread_id", "thread_id_hash", "message_id_hash", "domain", "address", "role",
            "entry_hash", "numseen",
        ]),
        "smtplog": smtplog,
    })
}

/// A read's earliest sighting as both stores have it: the seed's own time, or that the store wrote
/// the row while the runs went.
fn sighting(first_seen: &serde_json::Value) -> serde_json::Value {
    match first_seen.as_str() {
        Some("2026-10-01 08:00:00") => first_seen.clone(),
        Some(_) => serde_json::json!("<written>"),
        None => serde_json::Value::Null,
    }
}

fn sightings(established: &serde_json::Value) -> serde_json::Value {
    serde_json::Value::Array(
        established
            .as_array()
            .into_iter()
            .flatten()
            .map(|d| {
                let mut d = d.clone();
                d["first_seen"] = sighting(&d["first_seen"]);
                d
            })
            .collect(),
    )
}

/// The email logger's thread dumps, replayed through the core: each email's
/// `email-thread-domains` read answers what ace3's reads answered, and the writes its end carries
/// leave brocess as ace3 left it, hashes and all, from the seed through the whole conversation.
/// Then a journaled email's recipients land in smtplog.
#[tokio::test]
async fn the_email_logger_s_read_and_writes_replay_ace3_s_thread_dumps() {
    let core = logger_core().await;
    let seed: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(logger_fixture("seed.json")).expect("the seed reads"),
    )
    .expect("JSON");
    for row in seed["email_thread_domain"].as_array().expect("rows") {
        let hex = |key: &str| {
            row[key].as_str().map(|h| {
                (0..h.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
                    .collect::<Vec<u8>>()
            })
        };
        sqlx::query(
            "INSERT INTO brocess.email_thread_domain
                 (thread_id, thread_id_hash, message_id_hash, domain, address, role, entry_hash,
                  numseen, firstseendate)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamp)",
        )
        .bind(row["thread_id"].as_str())
        .bind(hex("thread_id_hash"))
        .bind(hex("message_id_hash"))
        .bind(row["domain"].as_str())
        .bind(row["address"].as_str())
        .bind(row["role"].as_str())
        .bind(hex("entry_hash"))
        .bind(row["numseen"].as_i64())
        .bind(row["firstseendate"].as_str())
        .execute(core.test_db.db().pool())
        .await
        .expect("seeds");
    }
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let mut runs: Vec<(String, std::path::PathBuf)> = [
        "01_thread_start",
        "02_reply",
        "03_lookalike_reply",
        "04_no_reply_headers",
        "05_calendar_response",
        "06_same_subject_elsewhere",
        "07_no_message_id",
    ]
    .iter()
    .map(|name| {
        (
            format!("email_logger/thread/{name}"),
            logger_fixture(&format!("{name}.email.rfc822")),
        )
    })
    .collect();
    let journaled = "ace3/email/o365_journaled_multi_rcpt.email.rfc822";
    runs.push((
        format!("email_logger/{journaled}"),
        ace_testkit::manifest_dir()
            .join("../../samples")
            .join(journaled),
    ));
    for (dump_name, path) in runs {
        let dump = ace_testkit::reference::Dump::load(&dump_name).expect("the dump reads");
        let (_, email) = email_root(&core, &path, "email_logger").await;
        let task = client
            .lease(&["email_logger".to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let context = ace_mod_brocess::threads::ThreadContext::of(&email, &[]);
        let reads = dump.value["brocess_reads"].as_array().expect("reads");
        if let Some(established) = reads.iter().find_map(|r| r.get("established")) {
            let request = ace_sdk::reads::EmailThreadDomainsRequest {
                thread_id: context.thread_id.clone(),
                thread_method: context.thread_method.to_owned(),
                normalized_subject: context.normalized_subject.clone(),
                participant_domains: context.participant_domains(),
            };
            let answer = client
                .read(
                    task.id,
                    "email-thread-domains",
                    &serde_json::to_value(&request).expect("JSON"),
                    false,
                )
                .await
                .unwrap_or_else(|e| panic!("{dump_name}: {e}"));
            assert_eq!(
                sightings(&answer["established"]),
                sightings(established),
                "{dump_name}"
            );
            let count = reads
                .iter()
                .find_map(|r| r.get("thread_message_count"))
                .expect("a count");
            assert_eq!(&answer["thread_message_count"], count, "{dump_name}");
            assert_eq!(answer["truncated"], false);
        } else {
            assert!(
                context.record().is_none(),
                "{dump_name}: no read, no thread"
            );
        }
        let mut writes = Vec::new();
        if let Some(rows) = ace_mod_brocess::logger::smtplog_rows(&email.log_entry) {
            writes.push(ace_sdk::writes::WireWrite {
                write: "smtp-log".to_owned(),
                body: serde_json::to_value(rows).expect("JSON"),
            });
        }
        if let Some(record) = context.record() {
            writes.push(ace_sdk::writes::WireWrite {
                write: "email-thread".to_owned(),
                body: serde_json::to_value(record).expect("JSON"),
            });
        }
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Skipped {
                    reason: "logged".to_owned(),
                    writes,
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{dump_name}: {e}"));
        let mut store = thread_store(&core).await;
        let mut ace3 = ace3_store(&dump.value["brocess_after"]);
        if dump_name.ends_with(journaled) {
            // its dump started from an empty brocess, so only its smtplog rows are its own
            ace3["email_thread_message"] = store["email_thread_message"].clone();
            ace3["email_thread_domain"] = store["email_thread_domain"].clone();
            assert!(!ace3["smtplog"].as_array().expect("rows").is_empty());
        } else {
            store["smtplog"] = ace3["smtplog"].clone();
        }
        assert_eq!(store, ace3, "{dump_name}");
    }
    // another email of the same thread, recorded again, changes nothing: ace3's ON DUPLICATE KEY
    // UPDATE id = id
    let before = thread_store(&core).await;
    let (_, email) = email_root(
        &core,
        &logger_fixture("02_reply.email.rfc822"),
        "email_logger",
    )
    .await;
    let task = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let record = ace_mod_brocess::threads::ThreadContext::of(&email, &[])
        .record()
        .expect("a thread");
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "logged".to_owned(),
                writes: vec![ace_sdk::writes::WireWrite {
                    write: "email-thread".to_owned(),
                    body: serde_json::to_value(record).expect("JSON"),
                }],
            },
        )
        .await
        .expect("ends");
    assert_eq!(thread_store(&core).await, before);
}

fn thread_request(email: &ace_results::types::email::EmailDetails) -> serde_json::Value {
    let context = ace_mod_brocess::threads::ThreadContext::of(email, &[]);
    serde_json::to_value(ace_sdk::reads::EmailThreadDomainsRequest {
        thread_id: context.thread_id.clone(),
        thread_method: context.thread_method.to_owned(),
        normalized_subject: context.normalized_subject.clone(),
        participant_domains: context.participant_domains(),
    })
    .expect("JSON")
}

/// `email-thread-domains`' refusals, a thread or subject no email in the root has (403), its bound
/// on the domains asked about (403) and on the rows read (truncated), and the replay route.
#[tokio::test]
async fn email_thread_domains_refuses_what_isn_t_the_root_s_thread_and_says_when_it_truncated() {
    let core = logger_core().await;
    let (_, email) = email_root(
        &core,
        &logger_fixture("02_reply.email.rfc822"),
        "email_logger",
    )
    .await;
    let (_, other) = email_root(
        &core,
        &logger_fixture("06_same_subject_elsewhere.email.rfc822"),
        "archive",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let ok = thread_request(&email);
    // a thread the root has, past the bound of rows read
    let thread_hash = ace_core::writes::hash("<inv-1@example.com>");
    sqlx::query(
        "INSERT INTO brocess.email_thread_domain
             (thread_id, thread_id_hash, domain, address, role, entry_hash)
         SELECT '<inv-1@example.com>', $1, 'example.com', 'a' || n || '@example.com', 'to',
                sha256(n::text::bytea)
         FROM generate_series(1, 10001) AS n",
    )
    .bind(&thread_hash)
    .execute(core.test_db.db().pool())
    .await
    .expect("fills the thread");
    let answer = client
        .read(task.id, "email-thread-domains", &ok, false)
        .await
        .expect("answers");
    assert_eq!(answer["truncated"], true);
    assert_eq!(answer["established"].as_array().map(Vec::len), Some(10_000));
    let admin =
        ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "w1").expect("a client");
    assert!(
        admin
            .read(task.id, "email-thread-domains", &ok, true)
            .await
            .is_ok()
    );
    let mut wrong_subject = ok.clone();
    wrong_subject["normalized_subject"] = serde_json::json!("another subject");
    assert_eq!(
        status(
            &client
                .read(task.id, "email-thread-domains", &wrong_subject, false)
                .await
        ),
        Some(403)
    );
    let mut too_many = ok.clone();
    too_many["participant_domains"] = serde_json::json!(
        (0..101)
            .map(|n| format!("d{n}.example"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        status(
            &client
                .read(task.id, "email-thread-domains", &too_many, false)
                .await
        ),
        Some(403)
    );
    assert_refusals(
        &core,
        task.id,
        "email-thread-domains",
        ok,
        thread_request(&other),
        archive_task.id,
    )
    .await;
}

/// A task's writes land with its end and only then: a write the module doesn't declare, one about
/// another email, one past its bound or one that doesn't read is refused and fails the task with
/// nothing written; a lost lease writes nothing; and a module's own write lands once.
#[tokio::test]
async fn a_task_s_writes_land_with_its_end_or_not_at_all() {
    let core = logger_core().await;
    let journaled = ace_testkit::manifest_dir()
        .join("../../samples/ace3/email/o365_journaled_multi_rcpt.email.rfc822");
    let smtplog = |source: &str| serde_json::json!({"rows": [{"source": source, "destination": "x@example.org"}]});
    let write = |name: &str, body: serde_json::Value| ace_sdk::writes::WireWrite {
        write: name.to_owned(),
        body,
    };
    let rows = |core: &Core| {
        let pool = core.test_db.db().pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM brocess.smtplog")
                .fetch_one(&pool)
                .await
                .expect("counts")
        }
    };
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let skipped = |writes| ace_sdk::wire::TaskEnd::Skipped {
        reason: "logged".to_owned(),
        writes,
    };
    let refusals = [
        // archive declares no write
        (
            "archive",
            vec![write("smtp-log", smtplog("a@example.com"))],
            403,
        ),
        (
            "email_logger",
            vec![write("no-such-write", serde_json::json!({}))],
            403,
        ),
        (
            "email_logger",
            vec![write("smtp-log", serde_json::json!({"rows": 5}))],
            400,
        ),
        (
            "email_logger",
            vec![write(
                "smtp-log",
                serde_json::json!({"rows": (0..1001).map(|n| serde_json::json!(
                    {"source": "a@example.com", "destination": format!("{n}@example.org")}
                )).collect::<Vec<_>>()}),
            )],
            403,
        ),
        (
            "email_logger",
            vec![
                write("smtp-log", smtplog("a@example.com")),
                write(
                    "email-thread",
                    serde_json::json!({
                        "thread_id": "<someone-else@example.com>",
                        "message_id": "<someone-else@example.com>",
                        "in_reply_to": null, "normalized_subject": null, "from_address": null,
                        "from_domain": null, "direction": null, "message_date": null,
                        "participants": [],
                    }),
                ),
            ],
            403,
        ),
    ];
    for (module, writes, expected) in refusals {
        let (root, _) = email_root(&core, &journaled, module).await;
        let task = client
            .lease(&[module.to_owned()], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let refused = client.end(task.id, &skipped(writes)).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert_eq!(rows(&core).await, 0, "{module}: nothing written");
    }
    // a lease lost before the end writes nothing
    let (_, _) = email_root(&core, &journaled, "email_logger").await;
    let task = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let w2 = client.as_worker("w2");
    let lost = w2
        .end(
            task.id,
            &skipped(vec![write("smtp-log", smtplog("a@example.com"))]),
        )
        .await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert_eq!(rows(&core).await, 0);
    // its own worker's end lands it, and the same pair again counts twice, as in ace3
    client
        .end(
            task.id,
            &skipped(vec![write(
                "smtp-log",
                serde_json::json!({"rows": [
                    {"source": "a@example.com", "destination": "x@example.org"},
                    {"source": "a@example.com", "destination": "x@example.org"},
                ]}),
            )]),
        )
        .await
        .expect("ends");
    let counted: (i64, f64) = sqlx::query_as(
        "SELECT numconnections, firstconnectdate FROM brocess.smtplog WHERE source = 'a@example.com'::bytea",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a row");
    assert_eq!(counted.0, 2);
    assert_eq!(
        counted.1.fract(),
        0.0,
        "whole seconds, as UNIX_TIMESTAMP(NOW())"
    );
    // a second end of the same task is refused, and writes nothing more
    let again = client
        .end(
            task.id,
            &skipped(vec![write("smtp-log", smtplog("a@example.com"))]),
        )
        .await;
    assert!(again.is_err());
    let count: i64 = sqlx::query_scalar(
        "SELECT numconnections FROM brocess.smtplog WHERE source = 'a@example.com'::bytea",
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("a row");
    assert_eq!(count, 2);
}

/// The email logger run as the lookups pool runs it, on an email whose thread an earlier one
/// started: its read goes through the pool's client, its writes land with its skip, and no result
/// is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_email_logger_runs_through_the_lease_api() {
    let core = logger_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_brocess::EmailLogger>::lookup(
                // no fluent-bit here: what goes to it is the reference test's
                Some(&serde_json::json!({"fluent_bit_logging_enabled": false})),
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    for name in ["01_thread_start", "02_reply"] {
        let (root, _) = email_root(
            &core,
            &logger_fixture(&format!("{name}.email.rfc822")),
            "email_logger",
        )
        .await;
        let task = client
            .lease(&[], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        let end = ace_pool::run::run_in_process(
            &client,
            &modules,
            task,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("runs");
        assert!(
            matches!(&end, ace_sdk::wire::TaskEnd::Skipped { writes, .. } if writes.len() == 1),
            "{end:?}"
        );
        let (state, _) = common::task_of(&core, root, "email_logger").await;
        assert_eq!(state, "done");
        let results: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM analysis.results WHERE root_id = $1 AND module = 'email_logger'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
        assert_eq!(results, 0);
    }
    let messages: i64 = sqlx::query_scalar("SELECT count(*) FROM brocess.email_thread_message")
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(messages, 2);
}

fn unhex(value: &serde_json::Value) -> Option<Vec<u8>> {
    let h = value.as_str()?;
    Some(
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
            .collect(),
    )
}

/// brocess's thread store as a dump's brocess has it, rows in order, times and all.
async fn seed_thread_store(core: &Core, store: &serde_json::Value) {
    let pool = core.test_db.db().pool();
    for m in store["email_thread_message"].as_array().expect("rows") {
        sqlx::query(
            "INSERT INTO brocess.email_thread_message
                 (insert_date, thread_id, thread_id_hash, message_id, message_id_hash, in_reply_to,
                  normalized_subject, normalized_subject_hash, from_address, from_domain,
                  direction, message_date)
             VALUES ($1::timestamp, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamp)",
        )
        .bind(m["insert_date"].as_str())
        .bind(m["thread_id"].as_str())
        .bind(unhex(&m["thread_id_hash"]))
        .bind(m["message_id"].as_str())
        .bind(unhex(&m["message_id_hash"]))
        .bind(m["in_reply_to"].as_str())
        .bind(m["normalized_subject"].as_str())
        .bind(unhex(&m["normalized_subject_hash"]))
        .bind(m["from_address"].as_str())
        .bind(m["from_domain"].as_str())
        .bind(m["direction"].as_i64().map(|d| d as i16))
        .bind(m["message_date"].as_str())
        .execute(pool)
        .await
        .expect("seeds a message");
    }
    for d in store["email_thread_domain"].as_array().expect("rows") {
        sqlx::query(
            "INSERT INTO brocess.email_thread_domain
                 (thread_id, thread_id_hash, message_id_hash, domain, address, role, entry_hash,
                  numseen, firstseendate)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamp)",
        )
        .bind(d["thread_id"].as_str())
        .bind(unhex(&d["thread_id_hash"]))
        .bind(unhex(&d["message_id_hash"]))
        .bind(d["domain"].as_str())
        .bind(d["address"].as_str())
        .bind(d["role"].as_str())
        .bind(unhex(&d["entry_hash"]))
        .bind(d["numseen"].as_i64())
        .bind(d["firstseendate"].as_str())
        .execute(pool)
        .await
        .expect("seeds a participant");
    }
}

/// Participants in the order ace3's `Conversation` keeps them, which the dumps record: those tied to
/// no message, then each message's, in the order the first of each was read.
fn as_ace3_keeps_them(participants: &serde_json::Value) -> serde_json::Value {
    let rows = participants.as_array().cloned().unwrap_or_default();
    let mut order: Vec<serde_json::Value> = Vec::new();
    for row in &rows {
        if !row["message_id_hex"].is_null() && !order.contains(&row["message_id_hex"]) {
            order.push(row["message_id_hex"].clone());
        }
    }
    let unattributed = rows
        .iter()
        .filter(|r| r["message_id_hex"].is_null())
        .cloned();
    let attributed = order.iter().flat_map(|hex| {
        rows.iter()
            .filter(move |r| &r["message_id_hex"] == hex)
            .cloned()
    });
    serde_json::Value::Array(unattributed.chain(attributed).collect())
}

/// A core whose pools run the thread module and archive, which declares no read.
async fn thread_core() -> Core {
    let modules = ["email_thread_analyzer", "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_brocess::thread::MANIFEST,
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config
        },
    )
    .await
}

/// `email-thread` over the brocess the logger's thread runs left: for each of the thread module's
/// dumps, the core answers what ace3's `get_conversation` answered, with the dump's caps.
#[tokio::test]
async fn email_thread_answers_what_ace3_s_get_conversation_did() {
    let core = thread_core().await;
    let store = ace_testkit::reference::Dump::load("email_logger/thread/07_no_message_id")
        .expect("the dump reads")
        .value["brocess_after"]
        .clone();
    seed_thread_store(&core, &store).await;
    let dumps = ace_testkit::reference::Dump::all("email_thread_analyzer").expect("the dumps");
    let values: Vec<String> = dumps
        .iter()
        .map(|d| {
            d.value["input"]["observable"]["value"]
                .as_str()
                .expect("a value")
                .to_owned()
        })
        .collect();
    let value_refs: Vec<&str> = values.iter().map(String::as_str).collect();
    root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &value_refs,
        "email_thread_analyzer",
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    for (dump, value) in dumps.iter().zip(&values) {
        let name = dump.short_name();
        let (max_messages, max_threads) = if name.ends_with(".capped") {
            (2, 1)
        } else {
            (50, 50)
        };
        let answer = client
            .read(
                task.id,
                "email-thread",
                &serde_json::json!({
                    "subject": {"type": "message_id", "value": value},
                    "max_messages": max_messages, "max_threads": max_threads,
                }),
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let ace3 = dump.value["brocess_reads"]
            .as_array()
            .and_then(|reads| reads.iter().find_map(|r| r.get("conversation")))
            .expect("ace3 read it");
        let mut ace_rs = answer["conversation"].clone();
        if let Some(participants) = ace_rs.get_mut("participants") {
            *participants = as_ace3_keeps_them(participants);
        }
        assert_eq!(&ace_rs, ace3, "{name}");
    }
}

/// `email-thread`'s refusals, a subject that isn't a message_id (403), its caps, and the cut it
/// says it made of the rows the roles come from.
#[tokio::test]
async fn email_thread_refuses_the_rest_and_says_when_it_cut_the_roles() {
    let core = thread_core().await;
    let store = ace_testkit::reference::Dump::load("email_logger/thread/07_no_message_id")
        .expect("the dump reads")
        .value["brocess_after"]
        .clone();
    seed_thread_store(&core, &store).await;
    let kind = ace_results::ObservableKind::MessageId;
    root_of(
        &core,
        kind,
        &["<inv-4@example.com>"],
        "email_thread_analyzer",
    )
    .await;
    let elsewhere = root_of(&core, kind, &["<inv-1@example.com>"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let archive_task = client
        .lease(&["archive".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(archive_task.root, elsewhere);
    let ok = serde_json::json!({"max_messages": 100000, "max_threads": 100000});
    let answer = client
        .read(task.id, "email-thread", &ok, false)
        .await
        .expect("caps past 500 are cut to it");
    assert_eq!(answer["conversation"]["roles_truncated"], false);
    // a same-subject thread past the bound of rows read
    sqlx::query(
        "INSERT INTO brocess.email_thread_domain
             (thread_id, thread_id_hash, domain, address, role, entry_hash)
         SELECT '<inv-4@example.com>', $1, 'example.com', 'a' || n || '@example.com', 'to',
                sha256(n::text::bytea)
         FROM generate_series(1, 10001) AS n",
    )
    .bind(ace_core::writes::hash("<inv-4@example.com>"))
    .execute(core.test_db.db().pool())
    .await
    .expect("fills the thread");
    let answer = client
        .read(task.id, "email-thread", &ok, false)
        .await
        .expect("answers");
    assert_eq!(answer["conversation"]["roles_truncated"], true);
    let not_a_message_id = serde_json::json!({
        "subject": {"type": "fqdn", "value": "example.com"}, "max_messages": 1, "max_threads": 1,
    });
    assert_eq!(
        status(
            &client
                .read(task.id, "email-thread", &not_a_message_id, false)
                .await
        ),
        Some(403)
    );
    let never = client
        .read(
            task.id,
            "email-thread",
            &serde_json::json!({"max_messages": 1, "max_threads": 1}),
            false,
        )
        .await
        .expect("answers");
    assert!(never["conversation"].is_object());
    assert_refusals(
        &core,
        task.id,
        "email-thread",
        ok,
        serde_json::json!({"subject": {"type": "message_id", "value": "<inv-1@example.com>"},
                           "max_messages": 1, "max_threads": 1}),
        archive_task.id,
    )
    .await;
}

/// The thread module run as the lookups pool runs it: its read goes through the pool's client and
/// its result lands; a message never recorded gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_thread_module_reads_its_conversation_through_the_lease_api() {
    let core = thread_core().await;
    let store = ace_testkit::reference::Dump::load("email_logger/thread/07_no_message_id")
        .expect("the dump reads")
        .value["brocess_after"]
        .clone();
    seed_thread_store(&core, &store).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_brocess::EmailThreadAnalyzer>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    for (value, stored) in [("<inv-3@examp1e.com>", 1), ("<never@example.com>", 0)] {
        let root = root_of(
            &core,
            ace_results::ObservableKind::MessageId,
            &[value],
            "email_thread_analyzer",
        )
        .await;
        let task = client
            .lease(&[], Duration::ZERO)
            .await
            .expect("leases")
            .expect("a task");
        ace_pool::run::run_in_process(
            &client,
            &modules,
            task,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("runs");
        let results: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM analysis.results
             WHERE root_id = $1 AND module = 'email_thread_analyzer'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
        assert_eq!(results, stored, "{value}");
    }
}

/// Two messages in the thread store, in threads of their own.
async fn seed_recorded_messages(core: &Core) {
    sqlx::query(
        "INSERT INTO brocess.email_thread_message
             (thread_id, thread_id_hash, message_id, message_id_hash)
         SELECT id, sha256(convert_to(id, 'UTF8')), id, sha256(convert_to(id, 'UTF8'))
         FROM unnest(ARRAY['<scanned@example.com>', '<other@example.org>']) AS id",
    )
    .execute(core.test_db.db().pool())
    .await
    .expect("seeds the store");
    // the same message recorded in a second thread is one answer
    sqlx::query(
        "INSERT INTO brocess.email_thread_message
             (thread_id, thread_id_hash, message_id, message_id_hash)
         VALUES ('<parent@example.com>', sha256(convert_to('<parent@example.com>', 'UTF8')),
                 '<scanned@example.com>', sha256(convert_to('<scanned@example.com>', 'UTF8')))",
    )
    .execute(core.test_db.db().pool())
    .await
    .expect("seeds the second thread");
}

/// `recorded-message-ids` (PLAN.md decision 29), ace3's `get_recorded_message_ids`: which of the
/// ids the store holds in any thread, normalized as the logger records them, each once; an empty
/// id is dropped; past 500 ids, or for a task whose observable isn't a message_id, it refuses
/// (403); and the rest of the contract's refusals.
#[tokio::test]
async fn recorded_message_ids_answers_what_the_store_holds_and_refuses_the_rest() {
    let modules = ["test_recorded_message_ids", "archive"];
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<recorded::AsksTheStore>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config
        },
    )
    .await;
    seed_recorded_messages(&core).await;
    let kind = ace_results::ObservableKind::MessageId;
    root_of(
        &core,
        kind,
        &["<anchor@example.com>"],
        "test_recorded_message_ids",
    )
    .await;
    root_of(&core, kind, &["<elsewhere@example.com>"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, "test_recorded_message_ids").await;
    let archive_task = lease_one(&client, "archive").await;

    let asked = serde_json::json!({"message_ids": [
        "scanned@example.com", " <other@example.org> ", "<never@example.com>", "",
        "<scanned@example.com>",
    ]});
    let answer = client
        .read(task.id, "recorded-message-ids", &asked, false)
        .await
        .expect("answers");
    assert_eq!(
        answer,
        serde_json::json!({"recorded": ["<other@example.org>", "<scanned@example.com>"]})
    );
    let none = client
        .read(
            task.id,
            "recorded-message-ids",
            &serde_json::json!({"message_ids": []}),
            false,
        )
        .await
        .expect("answers");
    assert_eq!(none, serde_json::json!({"recorded": []}));
    let at_the_bound: Vec<String> = (0..500).map(|n| format!("<{n}@example.com>")).collect();
    assert!(
        client
            .read(
                task.id,
                "recorded-message-ids",
                &serde_json::json!({"message_ids": at_the_bound}),
                false,
            )
            .await
            .is_ok()
    );
    let past_the_bound: Vec<String> = (0..501).map(|n| format!("<{n}@example.com>")).collect();
    assert_refusals(
        &core,
        task.id,
        "recorded-message-ids",
        asked,
        serde_json::json!({"message_ids": past_the_bound}),
        archive_task.id,
    )
    .await;
}

/// The read refuses a task whose observable isn't a message_id, and the module that declares it
/// gets its answer through the pool's client, as the lookups pool runs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recorded_message_ids_reaches_a_module_through_the_lease_api() {
    let names = ["test_recorded_message_ids"];
    let core = Core::start(
        vec![ace_sdk::Manifest::lookup::<recorded::AsksTheStore>()],
        &names,
        Duration::from_secs(30),
    )
    .await;
    seed_recorded_messages(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    // a task of the module on what isn't a message_id, which only a hand-made queue holds
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        "test_recorded_message_ids",
    )
    .await;
    let task = lease_one(&client, "test_recorded_message_ids").await;
    assert_eq!(
        status(
            &client
                .read(
                    task.id,
                    "recorded-message-ids",
                    &serde_json::json!({"message_ids": ["<scanned@example.com>"]}),
                    false,
                )
                .await
        ),
        Some(403)
    );
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<recorded::AsksTheStore>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let root = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["scanned@example.com"],
        "test_recorded_message_ids",
    )
    .await;
    let task = client
        .lease(&[], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    assert_eq!(task.root, root);
    ace_pool::run::run_in_process(
        &client,
        &modules,
        task,
        &tokio_util::sync::CancellationToken::new(),
    )
    .await
    .expect("runs");
    let (state, error) = common::task_of(&core, root, "test_recorded_message_ids").await;
    assert_eq!(state, "failed");
    assert!(
        error
            .as_deref()
            .is_some_and(|e| e.contains("recorded: <scanned@example.com>") && !e.contains("never")),
        "{error:?}"
    );
}

/// `email-thread` says the root's email is still to be recorded while a module that writes
/// `email-thread` has a task in the root that hasn't finished, and not once it has.
#[tokio::test]
async fn email_thread_says_while_the_root_s_email_is_still_to_be_recorded() {
    let modules = ["email_thread_analyzer", "email_logger"];
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_brocess::thread::MANIFEST,
            ace_mod_brocess::logger::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |config| config,
    )
    .await;
    let (root, _) = email_root(
        &core,
        &logger_fixture("01_thread_start.email.rfc822"),
        "email_logger",
    )
    .await;
    {
        let db = core.test_db.db();
        let mut tx = db.begin().await.expect("begins");
        let id = ace_core::tree::upsert_observable(
            &mut tx,
            root,
            &ace_results::NewObservable::new(
                ace_results::ObservableKind::MessageId,
                "<inv-1@example.com>",
            ),
        )
        .await
        .expect("adds")
        .id;
        ace_core::queue::enqueue(&mut tx, root, id, "email_thread_analyzer")
            .await
            .expect("queues");
        tx.commit().await.expect("commits");
    }
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let thread = client
        .lease(&["email_thread_analyzer".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let request = serde_json::json!({"max_messages": 50, "max_threads": 50});
    let answer = client
        .read(thread.id, "email-thread", &request, false)
        .await
        .expect("answers");
    assert_eq!(answer["recording"], true);
    let logger = client
        .lease(&["email_logger".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    client
        .end(
            logger.id,
            &ace_sdk::wire::TaskEnd::Skipped {
                reason: "logged".to_owned(),
                writes: Vec::new(),
            },
        )
        .await
        .expect("ends");
    let answer = client
        .read(thread.id, "email-thread", &request, false)
        .await
        .expect("answers");
    assert_eq!(answer["recording"], false);
}
