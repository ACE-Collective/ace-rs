use super::common::*;

fn archive_fixture(name: &str) -> std::path::PathBuf {
    ace_testkit::manifest_dir()
        .join("../../tools/ace3/dumps/fixtures/email_archive")
        .join(name)
}

/// The test-only key ace3's archive dumps were sealed with.
fn archive_key() -> ace_core::email_archive::ArchiveKey {
    let hex = std::fs::read_to_string(archive_fixture("key")).expect("the key reads");
    ace_core::email_archive::ArchiveKey::from_hex(&hex).expect("a key")
}

const ARCHIVE_MODULES: [&str; 3] = ["message_id_analyzer_v2", "email_archiver", "archive"];

/// A core whose pools run the archive's modules and archive, with the archive's key, or none.
async fn archive_core(key: bool) -> Core {
    let mut archive = ace_core::email_archive::ArchiveConfig::default();
    if key {
        archive = archive.with_key(archive_key());
    }
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_mod_emailarchive::message_id::MANIFEST,
            ace_mod_emailarchive::archiver::MANIFEST,
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &ARCHIVE_MODULES,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                ARCHIVE_MODULES.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config.archive(archive)
        },
    )
    .await
}

fn email_archive(core: &Core) -> ace_core::email_archive::EmailArchive {
    ace_core::email_archive::EmailArchive::new(
        core.test_db.db().clone(),
        core.bucket.clone(),
        ace_core::email_archive::ArchiveConfig::default().with_key(archive_key()),
    )
}

/// The archive ace3's Message-ID dumps read: fixtures/email_archive/store.json, each email archived at
/// its insert_date, and missing-object's object gone from the bucket's index.
async fn seed_archive_store(core: &Core) {
    let store: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(archive_fixture("store.json")).expect("reads"),
    )
    .expect("JSON");
    let archive = email_archive(core);
    for email in store["emails"].as_array().expect("emails") {
        let bytes =
            std::fs::read(archive_fixture(email["file"].as_str().expect("a file"))).expect("reads");
        let insert_date = chrono::NaiveDateTime::parse_from_str(
            email["insert_date"].as_str().expect("a date"),
            "%Y-%m-%d %H:%M:%S",
        )
        .expect("a date");
        let (_, object) = archive
            .seed(&ace_core::email_archive::Seed {
                email: &bytes,
                message_id: email["message_id"].as_str().expect("an id"),
                insert_date,
            })
            .await
            .expect("archives");
        if email["delete_file"] == true {
            sqlx::query("DELETE FROM store.objects WHERE pool = 'email_archive' AND sha256 = $1")
                .bind(object.to_hex())
                .execute(core.test_db.db().pool())
                .await
                .expect("loses the object");
        }
    }
}

/// `archived-email` answers each Message-ID ace3's dumps asked about as ace3's archive did: the newer
/// of two archives, the plaintext in the root's files held by the root, and nothing for an object
/// gone or one never archived, as ace3's `find_archived_email`; and it answers only the task's own
/// Message-ID.
#[tokio::test]
async fn archived_email_answers_as_ace3_s_archive_did_and_refuses_the_rest() {
    let core = archive_core(true).await;
    seed_archive_store(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let kind = ace_results::ObservableKind::MessageId;
    let dumps =
        ace_testkit::reference::Dump::all("message_id_analyzer_v2").expect("the dumps read");
    assert_eq!(dumps.len(), 6);
    for dump in dumps {
        let value = dump.value["input"]["observable"]["value"]
            .as_str()
            .expect("a value");
        let root = root_of(&core, kind, &[value], "message_id_analyzer_v2").await;
        let task = lease_one(&client, "message_id_analyzer_v2").await;
        let answer = client
            .read(task.id, "archived-email", &serde_json::json!({}), false)
            .await
            .expect("answers");
        match dump.analysis("MessageIDAnalysisV2") {
            Some(ace3) => {
                let file = &ace3["observables"][0];
                assert_eq!(answer["email"]["sha256"], file["value"], "{value}");
                assert_eq!(answer["email"]["size"], file["size"], "{value}");
                let held: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM store.holds WHERE pool = 'alert_files'
                                    AND sha256 = $1 AND holder_kind = 'root' AND holder_id = $2)",
                )
                .bind(answer["email"]["sha256"].as_str())
                .bind(root.to_string())
                .fetch_one(core.test_db.db().pool())
                .await
                .expect("reads");
                assert!(held, "{value}: the root holds the email");
            }
            None if value.contains("empty") => assert_eq!(answer["email"]["size"], 0, "{value}"),
            None => assert_eq!(
                answer,
                serde_json::json!({"email": null, "error": null}),
                "{value}"
            ),
        }
    }
    root_of(
        &core,
        kind,
        &["<archived-1@example.com>", "<archived-2@example.com>"],
        "message_id_analyzer_v2",
    )
    .await;
    let task = lease_one(&client, "message_id_analyzer_v2").await;
    let sibling =
        serde_json::json!({"subject": {"type": "message_id", "value": "<archived-2@example.com>"}});
    assert_eq!(
        status(
            &client
                .read(task.id, "archived-email", &sibling, false)
                .await
        ),
        Some(403)
    );
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["x.example.com"],
        "archive",
    )
    .await;
    let archive_task = lease_one(&client, "archive").await;
    assert_refusals(
        &core,
        task.id,
        "archived-email",
        serde_json::json!({}),
        serde_json::json!({"subject": {"type": "message_id", "value": "<elsewhere@example.com>"}}),
        archive_task.id,
    )
    .await;
}

/// The Message-ID module runs as the lookups pool runs it: it adds the email the core put in the root,
/// with no upload, and its result lands; a result that adds a file no read put there, or from a
/// module that declares no such read, is refused as a missing upload is (400).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_archive_readers_add_the_email_the_core_opened() {
    let core = archive_core(true).await;
    seed_archive_store(&core).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_emailarchive::MessageIdAnalyzer>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let pulled = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["<archived-2@example.com>"],
        "message_id_analyzer_v2",
    )
    .await;
    {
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
            matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
            "{end:?}"
        );
    }
    let plain = |name: &str| {
        Sha256(sha2::Sha256::digest(std::fs::read(archive_fixture(name)).expect("reads")).into())
            .to_hex()
    };
    for (root, module, sha256, path) in [(
        pulled,
        "message_id_analyzer_v2",
        plain("archived_2_resent.email.rfc822"),
        ace_mod_emailarchive::message_id::file_name("<archived-2@example.com>"),
    )] {
        // the email it added gets a task of its own
        let first: String = sqlx::query_scalar(
            "SELECT state::text FROM queue.tasks WHERE root_id = $1 AND module = $2 ORDER BY id LIMIT 1",
        )
        .bind(root)
        .bind(module)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the task");
        assert_eq!(first, "done", "{module}");
        let (value, file_path, tags): (String, String, Vec<String>) = sqlx::query_as(
            "SELECT o.value, f.path, o.tags FROM analysis.observables o
             JOIN analysis.files f ON f.root_id = o.root_id AND f.observable_id = o.id
             WHERE o.root_id = $1 AND o.type = 'file' AND f.path = $2",
        )
        .bind(root)
        .bind(&path)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the added email");
        assert_eq!((value, file_path), (sha256, path), "{module}");
        assert_eq!(tags, ["decrypted_email"], "{module}");
    }

    // a result naming a file nobody uploaded and the root doesn't hold is refused, and its task fails
    let root = root_of(
        &core,
        ace_results::ObservableKind::MessageId,
        &["<forged@example.com>"],
        "message_id_analyzer_v2",
    )
    .await;
    let task = lease_one(&client, "message_id_analyzer_v2").await;
    assert_eq!(task.root, root);
    let forged = Sha256(sha2::Sha256::digest(b"never put anywhere").into());
    let mut result = ace_results::ResultEnvelope::new(
        ace_results::types::email_archive::MessageIdAnalysis::default(),
    );
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("forged.rfc822").expect("a path"),
        forged,
        18,
    ));
    let raw = result.to_raw().expect("JSON");
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: raw,
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 400, .. })
        ),
        "{refused:?}"
    );
    // as for any upload that's missing: it could still be put right, so nothing lands and the task
    // stays the worker's
    let (state, _) = common::task_of(&core, root, "message_id_analyzer_v2").await;
    assert_eq!(state, "running");
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(files, 0);

    // nor may a module that declares no read putting a file there name one, even one its root holds
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["y.example.com"],
        "email_archiver",
    )
    .await;
    let held = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"a file the root holds",
            Some(&ace_core::bucket::Hold::root(root)),
        )
        .await
        .expect("puts")
        .object;
    let task = lease_one(&client, "email_archiver").await;
    assert_eq!(task.root, root);
    let mut result = ace_results::ResultEnvelope::new(
        ace_results::types::email_archive::EmailArchiveResults::default(),
    );
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("held.txt").expect("a path"),
        held.sha256,
        held.size,
    ));
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result.to_raw().expect("JSON"),
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 400, .. })
        ),
        "{refused:?}"
    );
    let (state, _) = common::task_of(&core, root, "email_archiver").await;
    assert_eq!(state, "running");
    let results: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.results WHERE root_id = $1")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts");
    assert_eq!(results, 0);
}

/// The archive's row for an email, by its sha256, as ace3's dumps write `archived_messages`: the
/// Message-ID's hash in upper-case hex and the email's digest in lower-case. Two samples with the same
/// bytes and Message-ID archived in the same second are one row, as ace3's `INSERT IGNORE` makes them.
async fn archive_row(core: &Core, email: &str) -> (i64, serde_json::Value) {
    let (archive_id, message_id_hash, hash): (i64, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT archive_id, message_id_hash, hash FROM email_archive.archive
         WHERE encode(hash, 'hex') = $1 ORDER BY archive_id DESC LIMIT 1",
    )
    .bind(email)
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("the row");
    let upper = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
    (
        archive_id,
        serde_json::json!([{
            "message_id_hash": upper(&message_id_hash),
            "digest": hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        }]),
    )
}

/// The same rows from ace3's dump.
fn ace3_archive_rows(dump: &ace_testkit::reference::Dump) -> serde_json::Value {
    dump.value["email_archive_after"]["archived_messages"]
        .as_array()
        .expect("rows")
        .iter()
        .map(
            |m| serde_json::json!({"message_id_hash": m["message_id_hash"], "digest": m["digest"]}),
        )
        .collect()
}

/// The archiver run as the lookups pool runs it, on each email ace3 archived: its write lands with its
/// result, the email is sealed in the archive's pool held by its row, and the row is ace3's: the
/// Message-ID to the email.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_archiver_s_write_lands_ace3_s_rows() {
    let core = archive_core(true).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new().with_lookup(
            ace_pool::modules::Entry::<ace_mod_emailarchive::EmailArchiver>::lookup(
                None,
                &ace_sdk::Secrets::new(),
            )
            .expect("the module"),
        ),
    );
    let samples = ace_testkit::manifest_dir().join("../../samples");
    let mut archived = 0;
    for dump in ace_testkit::reference::Dump::all("email_archiver").expect("the dumps read") {
        if dump.analysis("EmailArchiveResults").is_none() || dump.short_name().starts_with("local/")
        {
            continue;
        }
        archived += 1;
        let path = samples.join(dump.short_name());
        let (root, _) = email_root(&core, &path, "email_archiver").await;
        let email =
            Sha256(sha2::Sha256::digest(std::fs::read(&path).expect("reads")).into()).to_hex();
        let task = lease_one(&client, "email_archiver").await;
        let end = ace_pool::run::run_in_process(
            &client,
            &modules,
            task,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("runs");
        assert!(
            matches!(&end, ace_sdk::wire::TaskEnd::Done { writes, .. } if writes.len() == 1),
            "{end:?}"
        );
        // the root's analysis is done once the tasks the result made eligible end, which this pool
        // doesn't run
        while let Some(task) = client.lease(&[], Duration::ZERO).await.expect("leases") {
            assert_ne!(task.module, "email_archiver");
            client
                .end(
                    task.id,
                    &ace_sdk::wire::TaskEnd::Skipped {
                        reason: "not here".into(),
                        writes: Vec::new(),
                    },
                )
                .await
                .expect("ends");
        }
        let details: serde_json::Value = sqlx::query_scalar(
            "SELECT details FROM analysis.results WHERE root_id = $1 AND module = 'email_archiver'",
        )
        .bind(root)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the result");
        assert_eq!(details["hash"], email.as_str());
        assert_eq!(
            details,
            dump.analysis("EmailArchiveResults").expect("ace3's")["details"],
            "{}",
            dump.name
        );
        let (archive_id, rows) = archive_row(&core, &email).await;
        assert_eq!(rows, ace3_archive_rows(&dump), "{}", dump.name);
        let (object, holds): (String, i64) = sqlx::query_as(
            "SELECT a.object_sha256, (SELECT count(*) FROM store.holds h WHERE h.pool = 'email_archive'
                 AND h.sha256 = a.object_sha256 AND h.holder_kind = 'email_archive'
                 AND h.holder_id = a.archive_id::text AND h.expires_at > now() + interval '30 days')
             FROM email_archive.archive a WHERE a.archive_id = $1",
        )
        .bind(archive_id)
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("the row");
        assert_eq!(holds, 1, "the row holds its object past retention");
        let sealed = core
            .bucket
            .get("email_archive", &object.parse().expect("a sha256"))
            .await
            .expect("in the bucket");
        let sealed = std::fs::read(&sealed.path).expect("reads");
        assert!(
            sealed.starts_with(b"ACE-GCM\x01"),
            "sealed in ace3's v1 layout"
        );
        assert_eq!(
            ace_core::email_archive::open(&archive_key(), &sealed).expect("opens"),
            std::fs::read(&path).expect("reads")
        );
    }
    assert!(archived >= 10, "{archived}");
}

/// The archive write is refused, failing its task and writing nothing, from a module that doesn't
/// declare it, with a body that doesn't read (a field it hasn't, as the recipients it once had),
/// about another Message-ID, twice in one end, or to a core with no key; and a lease lost before the
/// end writes nothing.
#[tokio::test]
async fn the_archive_write_is_refused_unless_it_s_the_task_s_own_email() {
    let journaled = ace_testkit::manifest_dir()
        .join("../../samples/ace3/email/o365_journaled_multi_rcpt.email.rfc822");
    let write = |body: serde_json::Value| ace_sdk::writes::WireWrite {
        write: "email-archive".to_owned(),
        body,
    };
    let own = |message_id: &str| write(serde_json::json!({ "message_id": message_id }));
    let result = || {
        ace_results::ResultEnvelope::new(
            ace_results::types::email_archive::EmailArchiveResults::default(),
        )
        .to_raw()
        .expect("JSON")
    };
    let rows = |core: &Core| {
        let pool = core.test_db.db().pool().clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM email_archive.archive")
                .fetch_one(&pool)
                .await
                .expect("counts")
        }
    };
    let core = archive_core(true).await;
    let (_, email) = email_root(&core, &journaled, "archive").await;
    let mine = email.message_id.clone().expect("a Message-ID");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let refusals = [
        ("archive", vec![own(&mine)], 403),
        (
            "email_archiver",
            vec![write(serde_json::json!({"message_id": 5}))],
            400,
        ),
        (
            "email_archiver",
            vec![write(
                serde_json::json!({"message_id": mine, "recipients": ["r@example.com"]}),
            )],
            400,
        ),
        (
            "email_archiver",
            vec![own("<someone-else@example.com>")],
            403,
        ),
        ("email_archiver", vec![own(&mine), own(&mine)], 403),
    ];
    let mut first = true;
    for (module, writes, expected) in refusals {
        let root = if first {
            first = false;
            let task = client
                .lease(&[module.to_owned()], Duration::ZERO)
                .await
                .expect("leases")
                .expect("a task");
            let refused = client
                .end(
                    task.id,
                    &ace_sdk::wire::TaskEnd::Done {
                        result: result(),
                        writes,
                        probes: Default::default(),
                        keep: true,
                        keep_for_seconds: None,
                    },
                )
                .await;
            assert!(
                matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
                "{module}: {refused:?}"
            );
            task.root
        } else {
            let (root, _) = email_root(&core, &journaled, module).await;
            let task = client
                .lease(&[module.to_owned()], Duration::ZERO)
                .await
                .expect("leases")
                .expect("a task");
            let refused = client
                .end(
                    task.id,
                    &ace_sdk::wire::TaskEnd::Done {
                        result: result(),
                        writes,
                        probes: Default::default(),
                        keep: true,
                        keep_for_seconds: None,
                    },
                )
                .await;
            assert!(
                matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
                "{module}: {refused:?}"
            );
            root
        };
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert_eq!(rows(&core).await, 0, "{module}: nothing written");
    }
    // a lease lost before the end writes nothing; its own worker's end lands it
    email_root(&core, &journaled, "email_archiver").await;
    let task = client
        .lease(&["email_archiver".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let lost = client
        .as_worker("w2")
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result(),
                writes: vec![own(&mine)],
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(lost, Err(ace_pool::client::ClientError::LeaseLost(_))),
        "{lost:?}"
    );
    assert_eq!(rows(&core).await, 0);
    client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result(),
                writes: vec![own(&mine)],
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await
        .expect("lands");
    assert_eq!(rows(&core).await, 1);

    // a core with no key can't archive, and the task fails saying so
    let keyless = archive_core(false).await;
    let (root, _) = email_root(&keyless, &journaled, "email_archiver").await;
    let client =
        ace_pool::client::LeaseClient::new(&keyless.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_archiver".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result(),
                writes: vec![own(&mine)],
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    let (state, error) = common::task_of(&keyless, root, "email_archiver").await;
    assert_eq!(state, "failed");
    assert!(error.expect("why").contains("no encryption key"));
    assert_eq!(rows(&keyless).await, 0);
}

/// An `email-archive` write lands its archive row and bucket upload before `Api::land` takes
/// `analysis.roots FOR NO KEY UPDATE`, so S3 I/O and `store.objects` locking never hold the root
/// lock across concurrent task endings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_email_archive_landing_uploads_before_locking_the_root() {
    let journaled = ace_testkit::manifest_dir()
        .join("../../samples/ace3/email/o365_journaled_multi_rcpt.email.rfc822");
    let core = archive_core(true).await;
    let (root, email) = email_root(&core, &journaled, "email_archiver").await;
    let mine = email.message_id.clone().expect("a Message-ID");
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = client
        .lease(&["email_archiver".to_owned()], Duration::ZERO)
        .await
        .expect("leases")
        .expect("a task");

    let db = core.test_db.db();
    let mut holder = db.begin().await.expect("begins holder");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR NO KEY UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("locks root");

    let end = tokio::spawn(async move {
        let result = ace_results::ResultEnvelope::new(
            ace_results::types::email_archive::EmailArchiveResults::default(),
        )
        .to_raw()
        .expect("JSON");
        client
            .end(
                task.id,
                &ace_sdk::wire::TaskEnd::Done {
                    result,
                    writes: vec![ace_sdk::writes::WireWrite {
                        write: "email-archive".to_owned(),
                        body: serde_json::json!({ "message_id": mine }),
                    }],
                    probes: Default::default(),
                    keep: true,
                    keep_for_seconds: None,
                },
            )
            .await
    });

    until_sessions_wait(db, 1, "email_archiver landing").await;

    // While the landing is blocked on `analysis.roots FOR NO KEY UPDATE`, check whether it has
    // already written to `email_archive.archive` and `store.objects` before taking the root lock.
    let (archive_locked, objects_locked): (bool, bool) = sqlx::query_as(
        "SELECT
             EXISTS (
                 SELECT 1
                 FROM pg_locks wait_l
                 JOIN pg_stat_activity a ON a.pid = wait_l.pid
                 JOIN pg_locks held_l ON held_l.pid = wait_l.pid
                 JOIN pg_class c ON c.oid = held_l.relation
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE a.datname = current_database()
                   AND NOT wait_l.granted
                   AND held_l.granted
                   AND held_l.mode = 'RowExclusiveLock'
                   AND n.nspname = 'email_archive'
                   AND c.relname = 'archive'
             ),
             EXISTS (
                 SELECT 1
                 FROM pg_locks wait_l
                 JOIN pg_stat_activity a ON a.pid = wait_l.pid
                 JOIN pg_locks held_l ON held_l.pid = wait_l.pid
                 JOIN pg_class c ON c.oid = held_l.relation
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE a.datname = current_database()
                   AND NOT wait_l.granted
                   AND held_l.granted
                   AND held_l.mode = 'RowExclusiveLock'
                   AND n.nspname = 'store'
                   AND c.relname = 'objects'
             )",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads pg_locks for blocked landing");

    holder.rollback().await.expect("releases root lock");
    // hang guard: releasing the root lock lets the landing finish right away; this only stops a
    // lost wake hanging the test
    let landed = tokio::time::timeout(Duration::from_secs(60), end)
        .await
        .expect("landing finishes after root lock releases")
        .expect("landing task does not panic");
    assert!(landed.is_ok(), "landing failed: {landed:?}");
    assert_eq!(
        (archive_locked, objects_locked),
        (true, true),
        "expected email_archive.archive and store.objects writes to run before locking analysis.roots"
    );

    let archived: i64 = sqlx::query_scalar("SELECT count(*) FROM email_archive.archive")
        .fetch_one(db.pool())
        .await
        .expect("counts archive rows");
    assert_eq!(archived, 1);
    let (state, _) = common::task_of(&core, root, "email_archiver").await;
    assert_eq!(state, "done");
}

const PCAP_MODULES: [&str; 3] = ["pcap_analyzer", "pcap_files", "pcap_dns"];

/// pcap_analyzer stores the objects and certificates it carves for the root without adding them
/// (`ResultEnvelope::stored`), and pcap_files adds them with no upload, which the core takes from a
/// module that declares `Module::ADDS_STORED_FILES` when the root holds the file, giving it the
/// bucket's size; a module that doesn't declare it, or a file the root doesn't hold, is refused as a
/// missing upload is (400), and nothing lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pcap_files_adds_what_pcap_analyzer_stored() {
    let core = Core::start(
        vec![
            ace_sdk::Manifest::parser::<ace_mod_pcap::PcapAnalyzer>(),
            ace_sdk::Manifest::parser::<ace_mod_pcap::PcapFiles>(),
            ace_sdk::Manifest::parser::<ace_mod_pcap::PcapDns>(),
        ],
        &PCAP_MODULES,
        Duration::from_secs(60),
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "pool").expect("a client");
    let modules = std::sync::Arc::new(
        ace_pool::modules::Modules::new()
            .with_tools(ace_sdk::tools::SANDBOX_TOOLS)
            .with_parser(
                ace_pool::modules::Entry::<ace_mod_pcap::PcapAnalyzer>::parser(
                    None,
                    &ace_sdk::Secrets::new(),
                )
                .expect("the module"),
            )
            .with_parser(
                ace_pool::modules::Entry::<ace_mod_pcap::PcapFiles>::parser(
                    None,
                    &ace_sdk::Secrets::new(),
                )
                .expect("the module"),
            ),
    );
    let sample = ace_testkit::manifest_dir().join("../../samples/ace3/pcap/http_tls.pcapng");
    let root = file_root(&core, &sample, "http_tls.pcapng", "pcap_analyzer").await;
    let run = |module: &'static str| {
        let (client, modules) = (&client, &modules);
        async move {
            let task = lease_one(client, module).await;
            let end = ace_pool::run::run_in_process(
                client,
                modules,
                task,
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("runs");
            assert!(
                matches!(end, ace_sdk::wire::TaskEnd::Done { .. }),
                "{module}: {end:?}"
            );
        }
    };
    run("pcap_analyzer").await;
    // what it stored is the root's, and no file of the alert yet
    let payload = Sha256(sha2::Sha256::digest(b"plaintext payload carried over http\n").into());
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE pool = $1 AND holder_kind = 'root' AND holder_id = $2",
    )
    .bind(ALERT_FILES)
    .bind(root.to_string())
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("counts");
    // the capture, its payload and its certificate
    assert_eq!(held, 3);
    let files = |root: uuid::Uuid| {
        let pool = core.test_db.db().pool().clone();
        async move {
            let rows: Vec<(String, String)> = sqlx::query_as(
                "SELECT f.path, o.value FROM analysis.files f
                 JOIN analysis.observables o ON o.root_id = f.root_id AND o.id = f.observable_id
                 WHERE f.root_id = $1 ORDER BY f.path",
            )
            .bind(root)
            .fetch_all(&pool)
            .await
            .expect("the files");
            rows
        }
    };
    assert_eq!(files(root).await.len(), 1);
    let pcap: (i64,) =
        sqlx::query_as("SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'file'")
            .bind(root)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the capture");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    for module in ["pcap_files", "pcap_dns"] {
        ace_core::queue::enqueue(&mut tx, root, ace_core::tree::ObservableId(pcap.0), module)
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    run("pcap_files").await;
    let added = files(root).await;
    assert_eq!(
        added,
        [
            ("http_tls.pcapng".to_owned(), added[0].1.clone()),
            (
                "http_tls.pcapng.pcap_objects/http/payload.txt".to_owned(),
                payload.to_hex()
            ),
        ]
    );
    // the size is the bucket's, which pcap_files gave as 0
    let size: i64 =
        sqlx::query_scalar("SELECT size FROM store.objects WHERE pool = $1 AND sha256 = $2")
            .bind(ALERT_FILES)
            .bind(payload.to_hex())
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("the object");
    assert_eq!(size, 36);

    // pcap_dns doesn't declare that it adds stored files
    let task = lease_one(&client, "pcap_dns").await;
    let mut result =
        ace_results::ResultEnvelope::new(ace_results::types::pcap::PcapDnsAnalysis::default());
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("http_tls.pcapng.pcap_objects/http/copy.txt").expect("a path"),
        payload,
        0,
    ));
    let refused = client
        .end(
            task.id,
            &ace_sdk::wire::TaskEnd::Done {
                result: result.to_raw().expect("JSON"),
                writes: Vec::new(),
                probes: Default::default(),
                keep: true,
                keep_for_seconds: None,
            },
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 400, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(common::task_of(&core, root, "pcap_dns").await.0, "running");
    assert_eq!(files(root).await.len(), 2);
}
