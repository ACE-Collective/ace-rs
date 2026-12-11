use super::common::*;

/// A core whose catalog has the test modules that ask for a file and record a sandbox submission,
/// archive, which declares neither, and the fake collector; a second pool's token for the reads'
/// refusals.
async fn asks_core() -> Core {
    let names = ["test_file_collection", "test_sandbox", "archive"];
    let mut entries: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    entries.push(FAKE_COLLECTOR.pool_entry());
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let modules: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<asks::AsksForAFile>(),
            ace_sdk::Manifest::lookup::<asks::Sandboxes>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &entries,
        Duration::from_secs(30),
        move |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules,
            ));
            config.actions(catalog)
        },
    )
    .await
}

const LOCATION: &str = "host1@C:\\Users\\bob\\evil.ps1";

fn delay_with(writes: Vec<ace_sdk::writes::WireWrite>) -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Delay {
        after_seconds: 0.0,
        state: serde_json::Value::Null,
        scan: None,
        writes,
    }
}

fn skip_with(writes: Vec<ace_sdk::writes::WireWrite>) -> ace_sdk::wire::TaskEnd {
    ace_sdk::wire::TaskEnd::Skipped {
        reason: "asked".to_owned(),
        writes,
    }
}

/// The collections of the fake collector: id, status, result and the roots each is for.
async fn collections(core: &Core) -> Vec<(i64, String, Option<String>, Vec<uuid::Uuid>)> {
    sqlx::query_as(
        "SELECT a.id, a.status, a.result,
                array(SELECT r.root_id FROM queue.action_roots r WHERE r.action_id = a.id
                      ORDER BY r.created_at, r.root_id)
         FROM queue.actions a WHERE a.handler = 'fake_edr' ORDER BY a.id",
    )
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("reads")
}

/// A task of `module` on `value` in `root`, which it adds to the root if it isn't there.
async fn queue_on(
    core: &Core,
    root: uuid::Uuid,
    kind: ace_results::ObservableKind,
    value: &str,
    module: &str,
) {
    let mut tx = core.test_db.db().begin().await.expect("begins");
    let id = ace_core::tree::upsert_observable(
        &mut tx,
        root,
        &ace_results::NewObservable::new(kind, value),
    )
    .await
    .expect("adds")
    .id;
    ace_core::queue::enqueue(&mut tx, root, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
}

/// PLAN.md decision 49: a module's `file-collection` queues a collection of its own observable for
/// its root, with a delay as with a skip, and another root's joins it; the `file-collection` read
/// says where the root's stands; `file-collection-release` takes a root off it, cancelling it only
/// once nobody else waits, a person who asked included; and a collected file, which the root holds,
/// is added with no upload. One task is pending at a time, so each lease is the one meant.
#[tokio::test]
async fn a_module_asks_for_a_file_reads_its_collection_and_lets_go_of_it() {
    let core = asks_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let ask = || {
        write(
            "file-collection",
            serde_json::json!({"collector": "fake_edr"}),
        )
    };
    let read = serde_json::json!({"collector": "fake_edr"});
    let release = |value: &str| {
        write(
            "file-collection-release",
            serde_json::json!({"collector": "fake_edr",
                               "observables": [{"type": "file_location", "value": value}]}),
        )
    };
    let on_location = serde_json::json!({"collector": "fake_edr",
                                         "subject": {"type": "file_location", "value": LOCATION}});

    let first = root_of(&core, kind, &[LOCATION], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        client
            .read(task.id, "file-collection", &read, false)
            .await
            .expect("answers"),
        serde_json::json!({"collection": null}),
        "nothing asked yet"
    );
    client
        .end(task.id, &delay_with(vec![ask()]))
        .await
        .expect("the delay lands with its write");
    let queued = collections(&core).await;
    assert_eq!(queued.len(), 1);
    let (id, state, _, roots) = queued[0].clone();
    assert_eq!((state.as_str(), roots.as_slice()), ("NEW", &[first][..]));
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "file-collection", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["collection"]["id"], id);
    assert_eq!(answer["collection"]["status"], "NEW");
    assert_eq!(answer["collection"]["file"], serde_json::Value::Null);
    // asking again on the next run is the same collection
    client
        .end(task.id, &skip_with(vec![ask()]))
        .await
        .expect("ends");
    assert_eq!(collections(&core).await.len(), 1);

    // another root's module joins it
    let second = root_of(&core, kind, &[LOCATION], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, second);
    client
        .end(task.id, &skip_with(vec![ask()]))
        .await
        .expect("ends");
    assert_eq!(collections(&core).await[0].3, [first, second]);

    // the first lets go of it: the second still waits, so it isn't cancelled, and the first reads
    // nothing
    queue_on(&core, first, kind, "release1@C:\\x", module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, first);
    client
        .end(task.id, &skip_with(vec![release(LOCATION)]))
        .await
        .expect("ends");
    let after = collections(&core).await;
    assert_eq!(
        (after[0].1.as_str(), after[0].3.as_slice()),
        ("NEW", &[second][..])
    );
    queue_on(&core, first, kind, "read1@C:\\x", module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        client
            .read(task.id, "file-collection", &on_location, false)
            .await
            .expect("answers"),
        serde_json::json!({"collection": null})
    );
    client
        .end(task.id, &skip_with(Vec::new()))
        .await
        .expect("ends");

    // a person joins it through the API: when the second lets go, it isn't cancelled either
    let db = core.test_db.db();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});
    let mut tx = db.begin().await.expect("begins");
    let (joined, _) = ace_core::actions::ask_for_collection(
        &mut tx,
        &catalog,
        &ace_core::actions::CollectionRequest {
            handler: "fake_edr",
            observable_type: "file_location",
            observable_value: LOCATION,
            roots: &[],
            requested_by: &analyst,
            user: None,
        },
    )
    .await
    .expect("joins");
    tx.commit().await.expect("commits");
    assert_eq!(joined, ace_core::actions::Requested::Joined(id));
    queue_on(&core, second, kind, "release2@C:\\x", module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, second);
    client
        .end(task.id, &skip_with(vec![release(LOCATION)]))
        .await
        .expect("ends");
    let after = collections(&core).await;
    assert_eq!(
        (after[0].1.as_str(), after[0].3.len()),
        ("NEW", 0),
        "the person still waits"
    );

    // nobody waits on a module's own collection once its root lets go: it's cancelled
    let other = "host2@C:\\x.ps1";
    let third = root_of(&core, kind, &[other], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, third);
    client
        .end(task.id, &delay_with(vec![ask()]))
        .await
        .expect("delays");
    let task = lease_one(&client, module).await;
    client
        .end(task.id, &skip_with(vec![release(other)]))
        .await
        .expect("ends");
    let cancelled = collections(&core).await;
    assert_eq!(
        (cancelled[1].1.as_str(), cancelled[1].2.as_deref()),
        ("COMPLETED", Some("CANCELLED"))
    );

    // a collected file the root holds: the read gives it, and the result adds it with no upload
    let fourth = root_of(&core, kind, &["host3@C:\\y.ps1"], module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, fourth);
    client
        .end(task.id, &delay_with(vec![ask()]))
        .await
        .expect("delays");
    let held = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            b"collected from host3",
            Some(&ace_core::bucket::Hold::root(fourth)),
        )
        .await
        .expect("puts")
        .object;
    sqlx::query(
        "UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS', file_sha256 = $1,
                file_size = $2, file_name = 'y.ps1'
         WHERE handler = 'fake_edr' AND observable_value = 'host3@C:\\y.ps1'",
    )
    .bind(held.sha256.to_hex())
    .bind(i64::try_from(held.size).expect("a size"))
    .execute(db.pool())
    .await
    .expect("collects it");
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "file-collection", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["collection"]["result"], "SUCCESS");
    assert_eq!(
        answer["collection"]["file"],
        serde_json::json!({"sha256": held.sha256.to_hex(), "size": held.size, "name": "y.ps1"})
    );
    let mut result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 20,
        first_line: ace_results::Bytes::new(b"collected from host3".to_vec()),
        truncated: false,
    });
    result.files.push(ace_results::NewFile::new(
        ace_results::AlertPath::new("y.ps1").expect("a path"),
        held.sha256,
        held.size,
    ));
    client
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
        .await
        .expect("the collected file lands with no upload");
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM analysis.files WHERE root_id = $1")
        .bind(fourth)
        .fetch_one(db.pool())
        .await
        .expect("counts");
    assert_eq!(files, 1);

    // the read's refusals: a collector the core hasn't, a subject of another type or another root
    root_of(&core, kind, &["host9@C:\\z.ps1"], module).await;
    root_of(&core, kind, &["host9@C:\\z.ps1"], "archive").await;
    let task = lease_one(&client, module).await;
    let archive_task = lease_one(&client, "archive").await;
    for refused in [
        serde_json::json!({"collector": "no_such_edr"}),
        serde_json::json!({"collector": "fake_vendor"}),
    ] {
        assert_eq!(
            status(
                &client
                    .read(task.id, "file-collection", &refused, false)
                    .await
            ),
            Some(403),
            "{refused}"
        );
    }
    assert_refusals(
        &core,
        task.id,
        "file-collection",
        read,
        on_location,
        archive_task.id,
    )
    .await;
}

/// A `Done` end of a `test_file_collection` task with a `file-collection` write.
fn done_asking() -> ace_sdk::wire::TaskEnd {
    let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 5,
        first_line: ace_results::Bytes::new(b"asked".to_vec()),
        truncated: false,
    });
    ace_sdk::wire::TaskEnd::Done {
        result: result.to_raw().expect("JSON"),
        writes: vec![write(
            "file-collection",
            serde_json::json!({"collector": "fake_edr"}),
        )],
        probes: Default::default(),
        keep: true,
        keep_for_seconds: None,
    }
}

/// Issue #54: two landings in one root, each with a `file-collection` write on a location of its
/// own. A landing applied its writes before it locked the root, so the write's `queue.action_roots`
/// row took a key-share lock on the root through its foreign key, and the landing's own lock then
/// asked for `FOR UPDATE` on the row: with both holding the key share, each waited on the other's
/// upgrade, and Postgres aborted one (40P01), which `Db::transaction` ran again. The root's row is
/// held while both start, so both reach their first wait on it before either goes on. A landing
/// now locks the root before its writes, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_landings_asking_for_files_in_one_root_both_commit() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let other = "host1@C:\\Users\\bob\\other.ps1";
    let root = root_of(&core, kind, &[LOCATION], module).await;
    queue_on(&core, root, kind, other, module).await;
    let first =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let second =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w2").expect("a client");
    let one = lease_one(&first, module).await;
    let two = lease_one(&second, module).await;

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;
    let landed_one = tokio::spawn(async move {
        first
            .end(one.id, &done_asking())
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the first landing").await;
    let landed_two = tokio::spawn(async move {
        second
            .end(two.id, &done_asking())
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the second landing").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (landed_one, landed_two) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(landed_one, landed_two)
    })
    .await
    .expect("both end");
    assert_eq!(landed_one.expect("doesn't panic"), Ok(()));
    assert_eq!(landed_two.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    let asked = collections(&core).await;
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked
            .iter()
            .all(|(_, status, _, roots)| status == "NEW" && roots == &[root])
    );
}

/// Issue #54: a request for a collection for several alerts, from the GUI or the service, and a
/// delay asking for the same file in one of them. The request took the target's lock and then the
/// roots' key-share locks, through `queue.action_roots`'s foreign key; a delay locks its root and
/// then the target, so the two waited in a cycle. The delay reaches the root's row first and the
/// request second, while a holder keeps it. The request now takes its roots' key-share locks, in
/// order, before the target's, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_several_alerts_and_a_delay_asking_for_the_same_file_both_commit() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let root = root_of(&core, kind, &[LOCATION], module).await;
    let other = root_of(&core, kind, &["host2@C:\\x.ps1"], "archive").await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, module).await;
    assert_eq!(task.root, root);

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;
    let delayed = tokio::spawn(async move {
        client
            .end(
                task.id,
                &delay_with(vec![write(
                    "file-collection",
                    serde_json::json!({"collector": "fake_edr"}),
                )]),
            )
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the delay").await;
    let requested = tokio::spawn(ask_for(db.clone(), vec![other, root]));
    until_sessions_wait(db, 2, "the request").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (delayed, requested) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(delayed, requested)
    })
    .await
    .expect("both end");
    assert_eq!(delayed.expect("doesn't panic"), Ok(()));
    assert_eq!(requested.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    let asked = collections(&core).await;
    assert_eq!(
        asked.len(),
        1,
        "one collection, which both joined: {asked:?}"
    );
    let mut roots = asked[0].3.clone();
    roots.sort();
    let mut both = vec![root, other];
    both.sort();
    assert_eq!(roots, both);
}

/// An analyst's request for the fake collector's collection of `LOCATION` for `roots`, in a
/// transaction of its own, as the service makes it.
async fn ask_for(db: ace_core::db::Db, roots: Vec<uuid::Uuid>) -> Result<(), String> {
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4()});
    let (catalog, analyst, roots) = (&catalog, &analyst, &roots);
    db.transaction(ace_core::db::Isolation::ReadCommitted, |tx| {
        Box::pin(async move {
            ace_core::actions::ask_for_collection(
                tx,
                catalog,
                &ace_core::actions::CollectionRequest {
                    handler: "fake_edr",
                    observable_type: "file_location",
                    observable_value: LOCATION,
                    roots,
                    requested_by: analyst,
                    user: None,
                },
            )
            .await
        })
    })
    .await
    .map(|_| ())
    .map_err(|e| format!("{e:#}"))
}

/// Issue #54, review round 85: a request for several alerts locks them in id order, as a
/// transaction that locks several roots for update does (`svs_association`'s closing of a
/// maintenance window's alerts). The holder keeps the lower root while the closer waits for it,
/// with the higher still free, and the request, naming the higher first, waits too. Had the
/// request taken the higher root's key share first, the closer, once it had the lower, would wait
/// for the higher while the request waited for the lower.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_for_several_alerts_locks_them_in_the_order_others_do() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let mut roots = [
        root_of(&core, kind, &["host2@C:\\a.ps1"], "archive").await,
        root_of(&core, kind, &["host2@C:\\b.ps1"], "archive").await,
    ];
    roots.sort();
    let (lower, higher) = (roots[0], roots[1]);

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, lower).await;
    let closer = db.clone();
    let closed = tokio::spawn(async move {
        let mut tx = closer.begin().await.map_err(|e| format!("{e:#}"))?;
        sqlx::query("SELECT id FROM analysis.roots WHERE id = ANY ($1) ORDER BY id FOR UPDATE")
            .bind(vec![lower, higher])
            .execute(tx.conn())
            .await
            .map_err(|e| format!("{e:#}"))?;
        tx.commit().await.map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the closer").await;
    let requested = tokio::spawn(ask_for(db.clone(), vec![higher, lower]));
    until_sessions_wait(db, 2, "the request").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (closed, requested) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(closed, requested)
    })
    .await
    .expect("both end");
    assert_eq!(closed.expect("doesn't panic"), Ok(()));
    assert_eq!(requested.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
}

/// Issue #54, review round 85: a landing with a `file-collection-release` write, and a request for
/// the same file for its root. The release takes the target's lock; had the landing taken it
/// before the root's, the request, holding the root's key share, would wait for the target while
/// the landing waited for the root. With `FOR NO KEY UPDATE` (issue #59), the request's key share
/// and the landing's root lock no longer conflict with each other, so once the `FOR UPDATE` holder
/// rolls back they serialize on the target lock in either order, and both commit at the first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_landing_releasing_a_file_and_a_request_for_it_both_commit() {
    let core = asks_core().await;
    let db = core.test_db.db();
    let kind = ace_results::ObservableKind::FileLocation;
    let module = "test_file_collection";
    let root = root_of(&core, kind, &[LOCATION], module).await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, module).await;
    let mut end = done_asking();
    if let ace_sdk::wire::TaskEnd::Done { writes, .. } = &mut end {
        *writes = vec![write(
            "file-collection-release",
            serde_json::json!({"collector": "fake_edr",
                               "observables": [{"type": "file_location", "value": LOCATION}]}),
        )];
    }

    let deadlocks = deadlocks_counted(db).await;
    let holder = hold_root(db, root).await;
    let requested = tokio::spawn(ask_for(db.clone(), vec![root]));
    until_sessions_wait(db, 1, "the request").await;
    let landed = tokio::spawn(async move {
        client
            .end(task.id, &end)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the landing").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (requested, landed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(requested, landed)
    })
    .await
    .expect("both end");
    assert_eq!(requested.expect("doesn't panic"), Ok(()));
    assert_eq!(landed.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // The analyst's collection stands in either target-lock order: if the request ran first, the
    // release detached `root` leaving `[]`; if the release ran first, the request attached `[root]`.
    let asked = collections(&core).await;
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0].1.as_str(), "NEW");
    assert!(
        asked[0].3.is_empty() || asked[0].3.as_slice() == [root],
        "unexpected attached roots: {:?}",
        asked[0].3
    );
}

/// The file collection writes are refused, failing the task with nothing written, from a module
/// that doesn't declare them (403), with a body that doesn't read (400), naming a collector the core
/// hasn't or a handler that isn't a collector (403), twice in one end (403), past the release's
/// bound or naming another type (403), and for an observable of another type than the collector's
/// (403).
#[tokio::test]
async fn the_file_collection_writes_are_refused_as_the_contract_says() {
    let core = asks_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let ask = |collector: serde_json::Value| {
        write(
            "file-collection",
            serde_json::json!({"collector": collector}),
        )
    };
    let release = |observables: serde_json::Value| {
        write(
            "file-collection-release",
            serde_json::json!({"collector": "fake_edr", "observables": observables}),
        )
    };
    let many: Vec<serde_json::Value> = (0..=ace_sdk::writes::MAX_RELEASED)
        .map(|n| serde_json::json!({"type": "file_location", "value": format!("h{n}@c:\\x")}))
        .collect();
    let refusals = [
        ("archive", vec![ask(serde_json::json!("fake_edr"))], 403),
        ("test_file_collection", vec![ask(serde_json::json!(5))], 400),
        (
            "test_file_collection",
            vec![ask(serde_json::json!("no_such_edr"))],
            403,
        ),
        (
            "test_file_collection",
            vec![ask(serde_json::json!("fake_vendor"))],
            403,
        ),
        (
            "test_file_collection",
            vec![
                ask(serde_json::json!("fake_edr")),
                ask(serde_json::json!("fake_edr")),
            ],
            403,
        ),
        (
            "test_file_collection",
            vec![release(serde_json::json!(many))],
            403,
        ),
        (
            "test_file_collection",
            vec![release(
                serde_json::json!([{"type": "fqdn", "value": "example.com"}]),
            )],
            403,
        ),
    ];
    for (module, writes, expected) in refusals {
        let root = root_of(
            &core,
            ace_results::ObservableKind::FileLocation,
            &[LOCATION],
            module,
        )
        .await;
        let task = lease_one(&client, module).await;
        let refused = client.end(task.id, &delay_with(writes)).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        let (state, error) = common::task_of(&core, root, module).await;
        assert_eq!(state, "failed", "{module}");
        assert!(error.is_some(), "{module}");
        assert!(collections(&core).await.is_empty(), "{module}");
    }
    // a collector of another type than the task's observable's
    let root = root_of(
        &core,
        ace_results::ObservableKind::Hostname,
        &["host1"],
        "test_file_collection",
    )
    .await;
    let task = lease_one(&client, "test_file_collection").await;
    let refused = client
        .end(
            task.id,
            &delay_with(vec![ask(serde_json::json!("fake_edr"))]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(
        common::task_of(&core, root, "test_file_collection").await.0,
        "failed"
    );
    assert!(collections(&core).await.is_empty());
}

/// A root whose file, `bytes`, the bucket holds for it, with a task of `module` on it.
async fn sandbox_root(core: &Core, bytes: &[u8], module: &str) -> uuid::Uuid {
    use ace_core::tree;
    let db = core.test_db.db();
    let root = tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let sha256 = core
        .bucket
        .put_bytes(
            ALERT_FILES,
            bytes,
            Some(&ace_core::bucket::Hold::root(root.id)),
        )
        .await
        .expect("puts the file")
        .object
        .sha256;
    let mut tx = db.begin().await.expect("begins");
    let observable =
        ace_results::NewObservable::new(ace_results::ObservableKind::File, sha256.to_hex());
    let id = tree::upsert_observable(&mut tx, root.id, &observable)
        .await
        .expect("adds")
        .id;
    tree::add_file(&mut tx, root.id, id, "sample.exe", &[])
        .await
        .expect("records the file");
    ace_core::queue::enqueue(&mut tx, root.id, id, module)
        .await
        .expect("queues");
    tx.commit().await.expect("commits");
    root.id
}

/// PLAN.md decision 50: `sandbox-submission` records the task's own file for a sandbox once, from
/// any root, its verdict later, and the read gives the row and how many files were sent today, a
/// file the sandbox already knew not counted; the read and the write refuse what the contract says.
/// One task of the module is pending at a time, so each lease is the one meant.
#[tokio::test]
async fn a_sandbox_submission_is_recorded_once_and_counts_only_what_was_sent() {
    let core = asks_core().await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let module = "test_sandbox";
    let (sent, known) = (
        b"a sample to send".as_slice(),
        b"a sample the sandbox knows".as_slice(),
    );
    let record = |body: serde_json::Value| write("sandbox-submission", body);
    let read = serde_json::json!({"sandbox_type": "example_sandbox"});

    sandbox_root(&core, sent, module).await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        client
            .read(task.id, "sandbox-submission", &read, false)
            .await
            .expect("answers"),
        serde_json::json!({"submission": null, "submitted_today": 0})
    );
    client
        .end(
            task.id,
            &delay_with(vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "external_id": "7001", "submitted": true}),
            )]),
        )
        .await
        .expect("the delay lands with its write");
    let task = lease_one(&client, module).await;
    client
        .end(task.id, &skip_with(Vec::new()))
        .await
        .expect("ends");
    // another root with the same file reads the row, and its verdict lands on it
    sandbox_root(&core, sent, module).await;
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "sandbox-submission", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["submitted_today"], 1);
    assert_eq!(answer["submission"]["external_id"], "7001");
    assert_eq!(answer["submission"]["verdict"], serde_json::Value::Null);
    assert_eq!(answer["submission"]["submitted"], true);
    client
        .end(
            task.id,
            &skip_with(vec![record(serde_json::json!({
                "sandbox_type": "example_sandbox", "external_id": "9999", "submitted": false,
                "verdict": "malicious", "score": 87,
            }))]),
        )
        .await
        .expect("ends");
    let row: (Option<String>, bool, Option<String>, Option<i32>, bool) = sqlx::query_as(
        "SELECT external_id, submitted, verdict, score, completed_at IS NOT NULL
         FROM analysis.sandbox_submissions WHERE sha256 = $1 AND sandbox_type = 'example_sandbox'",
    )
    .bind(
        sha2::Sha256::digest(sent)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    )
    .fetch_one(core.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(
        row,
        (
            Some("7001".to_owned()),
            true,
            Some("malicious".to_owned()),
            Some(87),
            true
        ),
        "the first record's row, with the verdict"
    );
    // a file the sandbox already knew is recorded and not counted; another sandbox counts apart
    sandbox_root(&core, known, module).await;
    let task = lease_one(&client, module).await;
    client
        .end(
            task.id,
            &skip_with(vec![record(serde_json::json!({
                "sandbox_type": "example_sandbox", "external_id": "7002", "submitted": false,
                "verdict": "clean", "score": 0,
            }))]),
        )
        .await
        .expect("ends");
    sandbox_root(&core, known, module).await;
    let task = lease_one(&client, module).await;
    let answer = client
        .read(task.id, "sandbox-submission", &read, false)
        .await
        .expect("answers");
    assert_eq!(answer["submitted_today"], 1);
    assert_eq!(answer["submission"]["submitted"], false);
    assert_eq!(
        client
            .read(
                task.id,
                "sandbox-submission",
                &serde_json::json!({"sandbox_type": "other"}),
                false
            )
            .await
            .expect("answers")["submitted_today"],
        0
    );
    client
        .end(task.id, &skip_with(Vec::new()))
        .await
        .expect("ends");

    // the write's refusals, each failing its task with nothing written
    let rows = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM analysis.sandbox_submissions")
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts")
    };
    let before = rows().await;
    let long = "x".repeat(257);
    let refusals = [
        (
            "archive",
            vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true}),
            )],
            403,
        ),
        (
            module,
            vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox"}),
            )],
            400,
        ),
        (
            module,
            vec![record(
                serde_json::json!({"sandbox_type": "Example_Sandbox", "submitted": true}),
            )],
            403,
        ),
        (
            module,
            vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "external_id": long, "submitted": true}),
            )],
            403,
        ),
        (
            module,
            vec![
                record(serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true})),
                record(serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true})),
            ],
            403,
        ),
    ];
    for (module, writes, expected) in refusals {
        let root = sandbox_root(&core, b"a sample refused", module).await;
        let task = lease_one(&client, module).await;
        let refused = client.end(task.id, &skip_with(writes)).await;
        assert!(
            matches!(&refused, Err(ace_pool::client::ClientError::Api { status, .. }) if *status == expected),
            "{module}: {refused:?}"
        );
        assert_eq!(common::task_of(&core, root, module).await.0, "failed");
        assert_eq!(rows().await, before, "{module}: nothing written");
    }
    // about anything but a file
    let root = root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        module,
    )
    .await;
    let task = lease_one(&client, module).await;
    assert_eq!(
        status(
            &client
                .read(task.id, "sandbox-submission", &read, false)
                .await
        ),
        Some(403)
    );
    let refused = client
        .end(
            task.id,
            &skip_with(vec![record(
                serde_json::json!({"sandbox_type": "example_sandbox", "submitted": true}),
            )]),
        )
        .await;
    assert!(
        matches!(
            &refused,
            Err(ace_pool::client::ClientError::Api { status: 403, .. })
        ),
        "{refused:?}"
    );
    assert_eq!(common::task_of(&core, root, module).await.0, "failed");
    assert_eq!(rows().await, before);

    // the read's shared refusals, last, since they end the lease
    sandbox_root(&core, known, module).await;
    sandbox_root(&core, b"for the archive", "archive").await;
    let task = lease_one(&client, module).await;
    let archive_task = lease_one(&client, "archive").await;
    assert_refusals(
        &core,
        task.id,
        "sandbox-submission",
        read,
        serde_json::json!({"sandbox_type": "Not A Name"}),
        archive_task.id,
    )
    .await;
}

/// #41: a lease waiting up to 600 s for a task claims one whose notification was lost, once the
/// core's listener reconnects after its connection was ended: the listener's `Notice::Missed` sends
/// the lease to claim again. The task's notification is switched off, so only that can find it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_lease_claims_again_when_the_listener_reconnects() {
    let module = "test_recorded_message_ids";
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new(vec![ace_sdk::Manifest::lookup::<
            recorded::AsksTheStore,
        >()]),
        ace_core::modes::Modes::ace3(),
        &[module],
        Duration::from_secs(30),
        |mut config| {
            config.max_wait = Duration::from_secs(600);
            config
        },
    )
    .await;
    let db = core.test_db.db();
    sqlx::query("ALTER TABLE queue.tasks DISABLE TRIGGER tasks_notify")
        .execute(db.pool())
        .await
        .expect("switches the task notifications off");
    let waits = core.waits();
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let lease = tokio::spawn(async move {
        client
            .lease(&[module.to_owned()], Duration::from_secs(600))
            .await
    });
    // the lease found nothing and waits, for its 600 s with nothing due, so the task queued next is
    // found only by a wakeup
    let wait = waits.until(|_| true, "the lease never waited").await;
    assert_eq!(
        (wait.worker.as_str(), wait.due),
        ("test/w1", false),
        "{wait:?}"
    );
    root_of(
        &core,
        ace_results::ObservableKind::Fqdn,
        &["example.com"],
        module,
    )
    .await;
    let pids: Vec<i32> = sqlx::query_scalar(
        "SELECT pid FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%'",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads the backends");
    assert_eq!(pids.len(), 1, "{pids:?}");
    sqlx::query("SELECT pg_terminate_backend($1)")
        .bind(pids[0])
        .execute(db.pool())
        .await
        .expect("terminates");
    // hang guard: the reconnect is immediate; this only stops a lease that waits out its 600 s from
    // hanging the run
    let leased = tokio::time::timeout(Duration::from_secs(60), lease)
        .await
        .expect("the lease answers")
        .expect("joins")
        .expect("leases")
        .expect("a task");
    assert_eq!(leased.module, module);
}

/// #50: a lease request for a worker whose only task is delayed waits only until the delay ends,
/// and its wait's event, logged once it has read when that is, says so. The listener test above
/// relies on the event coming after that read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leases_wait_for_a_delayed_task_ends_when_the_delay_does() {
    let module = "test_counted";
    let core = Core::start(
        ace_pool::testing::test_manifests(),
        &[module],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let holder = ace_core::queue::Worker::new(
        db.clone(),
        "holder",
        vec![module.to_owned()],
        Duration::from_secs(30),
    );
    let waits = core.waits();
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    // the task's run_after is the database's now() plus the delay, and the wait is measured from
    // the core's clock: the two containers' clocks aren't one clock
    const CLOCKS: Duration = Duration::from_millis(50);
    // the lease waits only if its first claim comes before the delay ends; a try whose claim came
    // later took the task without waiting and shows nothing, so the next has twice the delay; four
    // tries, since the fourth's 16 s is the last delay shorter than the lease's 20 s wait
    let mut delay = Duration::from_secs(2);
    for tries in 1..=4 {
        let value = format!("try{tries}.example.com");
        common::root_with_tasks(&core, &[value], module).await;
        let task = holder.claim().await.expect("claims").expect("the task");
        holder
            .delay(task.id, delay, &serde_json::json!({}))
            .await
            .expect("delays");
        let before = waits.seen().len();
        // hang guard: the delay ends within seconds; this only keeps a lease that never answers
        // from hanging the run
        let leased = tokio::time::timeout(
            Duration::from_secs(60),
            client.lease(&[module.to_owned()], Duration::from_secs(20)),
        )
        .await
        .expect("the lease answers")
        .expect("leases")
        .expect("the task");
        assert_eq!(leased.id, task.id.0);
        let seen = waits.seen().split_off(before);
        let Some(wait) = seen.first() else {
            delay *= 2;
            continue;
        };
        assert!(wait.due, "{seen:?}");
        assert!(wait.wait <= delay + CLOCKS, "{seen:?}");
        return;
    }
    panic!("in four tries the lease never waited: its claim always came after the delay ended");
}

mod kept_files {
    use ace_results::ObservableKind;
    use ace_sdk::cache::{Cache, CachePaths};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    #[derive(
        Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct KeptNote {}

    impl ace_results::AnalysisType for KeptNote {
        const NAME: &'static str = "test_kept_note";
        const VERSION: u32 = 1;
        const MODULE: &'static str = "test_keeps_files";
    }

    #[derive(
        Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
    )]
    #[serde(deny_unknown_fields)]
    pub struct AddsNote {}

    impl ace_results::AnalysisType for AddsNote {
        const NAME: &'static str = "test_adds_note";
        const VERSION: u32 = 1;
        const MODULE: &'static str = "test_adds";
    }

    /// Where `Keeps` puts the files it adds: under a directory named after its observable.
    pub fn dir(_: ObservableKind, value: &str) -> String {
        format!("{value}/")
    }

    /// A cacheable lookup whose results add files, whose tasks the tests end themselves.
    pub struct Keeps;

    impl Module for Keeps {
        const NAME: &'static str = "test_keeps_files";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const ADDS_FETCHED_FILES: bool = true;
        const CACHE: Option<Cache> = Some(Cache {
            paths: CachePaths::Under(dir),
            ..Cache::new(1, std::time::Duration::from_secs(3600))
        });
        type Output = KeptNote;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Keeps)
        }
    }

    impl Lookup for Keeps {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<KeptNote>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }

    /// A lookup whose results add observables and files, whose tasks the tests end themselves.
    pub struct Adds;

    impl Module for Adds {
        const NAME: &'static str = "test_adds";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const ADDS_FETCHED_FILES: bool = true;
        type Output = AddsNote;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Adds)
        }
    }

    impl Lookup for Adds {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<AddsNote>, ModuleError> {
            Err(ModuleError::other("the tests end its tasks themselves"))
        }
    }
}

/// A core running `Keeps` and `Adds`, in a mode `kept` that runs both.
async fn kept_files_core() -> Core {
    let mode = ace_core::modes::AnalysisMode {
        name: "kept".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec!["test_keeps_files".to_owned(), "test_adds".to_owned()],
        disabled_modules: Vec::new(),
    };
    Core::start_with(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<kept_files::Keeps>(),
            ace_sdk::Manifest::lookup::<kept_files::Adds>(),
        ]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &["test_keeps_files", "test_adds"],
        Duration::from_secs(30),
    )
    .await
}

/// A root in the `kept` mode with a task of `module` on each fqdn in `values`.
async fn kept_root(core: &Core, module: &str, values: &[&str]) -> uuid::Uuid {
    let root = ace_core::tree::NewRoot::new("kept");
    let mut tx = core.test_db.db().begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    for value in values {
        queue_on(
            core,
            root.id,
            ace_results::ObservableKind::Fqdn,
            value,
            module,
        )
        .await;
    }
    root.id
}

/// A `Done` end of `module`'s task that adds `files`, uploaded for `task` first, and the fqdns
/// `adds`.
async fn done_adding(
    client: &ace_pool::client::LeaseClient,
    module: &str,
    task: i64,
    dir: &Path,
    files: &[(&str, &[u8])],
    adds: &[&str],
) -> ace_sdk::wire::TaskEnd {
    let mut result = match module {
        "test_keeps_files" => ace_results::ResultEnvelope::new(kept_files::KeptNote {}).to_raw(),
        _ => ace_results::ResultEnvelope::new(kept_files::AddsNote {}).to_raw(),
    }
    .expect("raw");
    for (path, bytes) in files {
        let sha256 = Sha256(sha2::Sha256::digest(bytes).into());
        let url = client
            .upload_url(task, &sha256, bytes.len() as u64)
            .await
            .expect("a URL");
        upload_bytes(client, &url, dir, bytes).await;
        result.files.push(
            serde_json::from_value(serde_json::json!({
                "path": path, "sha256": sha256.to_hex(), "size": bytes.len(),
            }))
            .expect("a file"),
        );
    }
    for value in adds {
        result.observables.push(ace_results::NewObservable::new(
            ace_results::ObservableKind::Fqdn,
            *value,
        ));
    }
    ace_sdk::wire::TaskEnd::Done {
        result,
        writes: Vec::new(),
        probes: Default::default(),
        keep: true,
        keep_for_seconds: None,
    }
}

/// Leases the tasks of `module` in `root`, one per client, by their observables' values.
async fn lease_each(
    core: &Core,
    module: &str,
    values: &[&str],
) -> Vec<(ace_pool::client::LeaseClient, i64)> {
    let mut leased = Vec::new();
    for _ in values {
        let client = ace_pool::client::LeaseClient::new(
            &core.url,
            common::TOKEN,
            &format!("w{}", leased.len()),
        )
        .expect("a client");
        let task = lease_one(&client, module).await;
        leased.push((task.observable.value.clone(), client, task.id));
    }
    values
        .iter()
        .map(|value| {
            let at = leased
                .iter()
                .position(|(v, _, _)| v == value)
                .unwrap_or_else(|| {
                    panic!(
                        "no task on {value}: {:?}",
                        leased.iter().map(|l| &l.0).collect::<Vec<_>>()
                    )
                });
            let (_, client, task) = leased.remove(at);
            (client, task)
        })
        .collect()
}

/// The root's results of `module`, as (observable value, whether a kept result stood in).
async fn results_of(core: &Core, root: uuid::Uuid, module: &str) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT o.value, r.cached_at IS NOT NULL FROM analysis.results r
         JOIN analysis.observables o ON o.id = r.observable_id
         WHERE r.root_id = $1 AND r.module = $2 ORDER BY o.value",
    )
    .bind(root)
    .bind(module)
    .fetch_all(core.test_db.db().pool())
    .await
    .expect("reads")
}

/// The result kept for known.example, which adds `bytes`, landed in a root of its own, which is
/// then cancelled: its landing queued test_adds on known.example, which no later lease is for.
async fn keep_a_result_adding(core: &Core, dir: &Path, bytes: &[u8]) -> uuid::Uuid {
    let first = kept_root(core, "test_keeps_files", &["known.example"]).await;
    let [(client, task)] = &lease_each(core, "test_keeps_files", &["known.example"]).await[..]
    else {
        unreachable!("one task")
    };
    let end = done_adding(
        client,
        "test_keeps_files",
        *task,
        dir,
        &[("known.example/same.bin", bytes)],
        &[],
    )
    .await;
    client.end(*task, &end).await.expect("ends");
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM cache.results")
        .fetch_one(core.test_db.db().pool())
        .await
        .expect("counts");
    assert_eq!(kept, 1);
    cancel(core, first).await;
    first
}

/// A landing that adds known.example in a root of its own, through the lease API.
async fn land_adding_known(core: &Core, dir: &Path, value: &str) -> uuid::Uuid {
    let root = kept_root(core, "test_adds", &[value]).await;
    let [(client, task)] = &lease_each(core, "test_adds", &[value]).await[..] else {
        unreachable!("one task")
    };
    let end = done_adding(client, "test_adds", *task, dir, &[], &["known.example"]).await;
    client.end(*task, &end).await.expect("ends");
    root
}

/// A kept result whose file the bucket is deleting is a miss both when the task is queued
/// (`Orchestrator::try_hit`) and when a pool leases it (`Api::land_kept` -> `Orchestrator::land_kept`):
/// the module's task is queued, leasing delivers the task to the pool instead of landing the kept
/// result, and the root holds none of the result's files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hit_whose_file_is_going_is_a_miss() {
    let core = kept_files_core().await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let bytes: &[u8] = b"bytes the bucket is deleting";
    keep_a_result_adding(&core, dir.path(), bytes).await;
    sqlx::query("UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2")
        .bind(ALERT_FILES)
        .bind(Sha256(sha2::Sha256::digest(bytes).into()).to_hex())
        .execute(db.pool())
        .await
        .expect("marks the object going");
    let root = land_adding_known(&core, dir.path(), "c.example").await;
    assert_eq!(results_of(&core, root, "test_keeps_files").await, []);
    assert!(
        core.tasks(root).await.contains(&(
            "test_keeps_files".to_owned(),
            "known.example".to_owned(),
            "queued".to_owned()
        )),
        "{:?}",
        core.tasks(root).await
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE holder_kind = 'root' AND holder_id = $1",
    )
    .bind(root.to_string())
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(held, 0);

    // Leasing the queued tasks exercises `Api::land_kept` -> `Orchestrator::land_kept` for
    // `known.example`: because the kept object is still `deleting`, `land_kept` returns `Ok(None)`
    // and the pool receives the task rather than landing a cached hit pointing at deleting bytes.
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w-kept").expect("a client");
    let mut leased_known = false;
    for _ in 0..2 {
        let leased = client
            .lease(&["test_keeps_files".to_owned()], common::LEASE_WAIT)
            .await
            .expect("leases")
            .expect("pool receives queued test_keeps_files task");
        if leased.root == root && leased.observable.value == "known.example" {
            leased_known = true;
            break;
        }
    }
    assert!(
        leased_known,
        "pool must receive the queued test_keeps_files task on known.example when kept file is deleting"
    );
    assert_eq!(results_of(&core, root, "test_keeps_files").await, []);
    let held_after_lease: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE holder_kind = 'root' AND holder_id = $1",
    )
    .bind(root.to_string())
    .fetch_one(db.pool())
    .await
    .expect("counts after lease");
    assert_eq!(held_after_lease, 0);
}

/// Which transaction acquires the root's lock first in
/// `a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_in_order`.
#[derive(Clone, Copy)]
enum HitLandingOrder {
    /// The landing with the cache hit acquires the root first while the sibling landing holds
    /// `FOR KEY SHARE` on the same bytes from `Bucket::put_in`.
    HitFirst,
    /// The landing putting the bytes acquires the root first while the cache-hit landing waits.
    LandingFirst,
}

/// Issue #55: a landing whose eligibility hits the analysis cache (`Orchestrator::try_hit` ->
/// `cache::hold_files`) and a sibling landing putting the same bytes (`Bucket::put_in`) in one
/// root both commit in either order with zero deadlocks, and the cache hit lands directly without
/// falling back to a miss.
async fn a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_in_order(
    order: HitLandingOrder,
) {
    let core = kept_files_core().await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let same: &[u8] = match order {
        HitLandingOrder::HitFirst => {
            b"bytes a kept result and a sibling's landing both add (hit first)"
        }
        HitLandingOrder::LandingFirst => {
            b"bytes a kept result and a sibling's landing both add (landing first)"
        }
    };

    let first = keep_a_result_adding(&core, dir.path(), same).await;

    // alone, a landing that adds known.example lands the kept result in place of a task
    let alone = land_adding_known(&core, dir.path(), "c.example").await;
    assert_eq!(
        results_of(&core, alone, "test_keeps_files").await,
        [("known.example".to_owned(), true)]
    );
    cancel(&core, alone).await;

    // in another root, b.example's landing adds known.example while a.example's adds the bytes
    let root = kept_root(&core, "test_adds", &["a.example", "b.example"]).await;
    let mut leased = lease_each(&core, "test_adds", &["a.example", "b.example"])
        .await
        .into_iter();
    let (adds_bytes, bytes_task) = leased.next().expect("a.example's");
    let (adds_known, known_task) = leased.next().expect("b.example's");
    let puts = done_adding(
        &adds_bytes,
        "test_adds",
        bytes_task,
        dir.path(),
        &[("a.example/same.bin", same)],
        &[],
    )
    .await;
    let hits = done_adding(
        &adds_known,
        "test_adds",
        known_task,
        dir.path(),
        &[],
        &["known.example"],
    )
    .await;

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    let (hit, put) = match order {
        HitLandingOrder::HitFirst => {
            let hit = tokio::spawn(async move {
                adds_known
                    .end(known_task, &hits)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
            until_sessions_wait(db, 1, "the landing with the hit").await;
            let put = tokio::spawn(async move {
                adds_bytes
                    .end(bytes_task, &puts)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
            until_sessions_wait(db, 2, "the landing that adds the bytes").await;
            (hit, put)
        }
        HitLandingOrder::LandingFirst => {
            let put = tokio::spawn(async move {
                adds_bytes
                    .end(bytes_task, &puts)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
            until_sessions_wait(db, 1, "the landing that adds the bytes").await;
            let hit = tokio::spawn(async move {
                adds_known
                    .end(known_task, &hits)
                    .await
                    .map_err(|e| format!("{e:#}"))
            });
            until_sessions_wait(db, 2, "the landing with the hit").await;
            (hit, put)
        }
    };
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (hit, put) =
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(hit, put) })
            .await
            .expect("both end");
    assert_eq!(hit.expect("doesn't panic"), Ok(()));
    assert_eq!(put.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // the cache hit landed directly without falling back to a queued task
    assert_eq!(
        results_of(&core, root, "test_keeps_files").await,
        [("known.example".to_owned(), true)]
    );
    assert!(
        !core.tasks(root).await.contains(&(
            "test_keeps_files".to_owned(),
            "known.example".to_owned(),
            "queued".to_owned()
        )),
        "{:?}",
        core.tasks(root).await
    );
    let holders: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds
         WHERE pool = $1 AND sha256 = $2 AND holder_kind = 'root' ORDER BY holder_id",
    )
    .bind(ALERT_FILES)
    .bind(Sha256(sha2::Sha256::digest(same).into()).to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let mut roots = vec![first.to_string(), alone.to_string(), root.to_string()];
    roots.sort();
    assert_eq!(
        holders,
        roots
            .into_iter()
            .map(|r| ("root".to_owned(), r))
            .collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_hit_first() {
    a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_in_order(
        HitLandingOrder::HitFirst,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_landing_first() {
    a_hit_and_a_landing_putting_the_same_bytes_in_one_root_commit_in_order(
        HitLandingOrder::LandingFirst,
    )
    .await;
}

/// A YARA result of the file at `target` with matches of QA-mode `(rule, uuid)` pairs, as the
/// YARA module's end has it, so its landing queues a `yara_qa` task.
fn yara_qa_matches(target: &str, rules: &[(&str, &str)]) -> ace_sdk::wire::TaskEnd {
    use ace_results::types::yara::{ScanResult, YaraScanResults};
    let scan_results = rules
        .iter()
        .map(|(rule, uuid)| {
            let meta = serde_json::json!({
                "uuid": uuid,
                "modifiers": "qa",
            });
            ScanResult {
                rule: (*rule).to_owned(),
                namespace: "fixture".to_owned(),
                meta: meta.as_object().expect("an object").clone(),
                tags: Vec::new(),
                commit: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
                ruleset: None,
                target: target.to_owned(),
                strings: Vec::new(),
                context: Vec::new(),
                match_context: Vec::new(),
            }
        })
        .collect();
    let result = ace_results::ResultEnvelope::new(YaraScanResults { scan_results })
        .to_raw()
        .expect("raw");
    ace_sdk::wire::TaskEnd::Done {
        result,
        writes: Vec::new(),
        probes: Default::default(),
        keep: false,
        keep_for_seconds: None,
    }
}

/// A YARA result of the file at `target` with a match of a rule in QA mode, as the YARA
/// module's end has it, so its landing queues a `yara_qa` task.
fn yara_qa_match(target: &str) -> ace_sdk::wire::TaskEnd {
    yara_qa_matches(
        target,
        &[("qa_candidate", "6a1d3b7e-2f4c-4e8a-9b0d-5c7e1f2a3b4c")],
    )
}

/// The QA recorder (`yara_qa::record`) and a sibling landing putting the same bytes in one root
/// both commit without deadlocking: `put_in` and `hold_in` take `FOR KEY SHARE` on `store.objects`
/// rather than an exclusive row lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_qa_recorder_and_a_landing_putting_the_same_bytes_both_commit() {
    let yara = ace_mod_yara::MANIFEST.name;
    let mode = ace_core::modes::AnalysisMode {
        name: "qa".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![yara.to_owned(), "test_adds".to_owned()],
        disabled_modules: Vec::new(),
    };
    let core = Core::start_with(
        ace_core::eligibility::Catalog::new([
            ace_mod_yara::MANIFEST,
            ace_sdk::Manifest::lookup::<kept_files::Adds>(),
        ]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &[yara, "test_adds"],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let same: &[u8] = b"xx QA ONLY xx, which a sibling's landing adds too";
    let (root, sha256) = common::root_with_bytes(&core, "qa", same, "invoice.pdf").await;
    queue_on(
        &core,
        root,
        ace_results::ObservableKind::Fqdn,
        "a.example",
        "test_adds",
    )
    .await;

    // the YARA result with a QA match lands, which queues the recorder's task
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "yara").expect("a client");
    let scanned = lease_one(&scanner, yara).await;
    scanner
        .end(scanned.id, &yara_qa_match("invoice.pdf"))
        .await
        .expect("ends");
    let worker = ace_core::yara_qa::recorder_worker(db.clone());
    let qa = worker.claim().await.expect("claims").expect("the QA task");
    assert_eq!(qa.module, ace_core::yara_qa::QA_MODULE);
    // a.example's task adds the same bytes as a file of its result
    let (adds, adds_task) = lease_each(&core, "test_adds", &["a.example"])
        .await
        .remove(0);
    let puts = done_adding(
        &adds,
        "test_adds",
        adds_task,
        dir.path(),
        &[("a.example/same.bin", same)],
        &[],
    )
    .await;

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR UPDATE")
        .bind(root)
        .execute(holder.conn())
        .await
        .expect("holds the root's row");
    let bucket = core.bucket.clone();
    let recorded = tokio::spawn(async move {
        ace_core::yara_qa::record(&worker, &bucket, &qa)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the recorder").await;
    let landed = tokio::spawn(async move {
        adds.end(adds_task, &puts)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "the landing that adds the bytes").await;
    holder.rollback().await.expect("lets the root's row go");
    // hang guard: both go on once the root's row is let go, or Postgres's deadlock check aborts one
    // within its deadlock_timeout; this only stops a lost wake hanging the run
    let (recorded, landed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(recorded, landed)
    })
    .await
    .expect("both end");
    let recorded = recorded.expect("doesn't panic").expect("records");
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(landed.expect("doesn't panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // the bytes are the root's and the QA match's
    let mut holds: Vec<(String, String)> = sqlx::query_as(
        "SELECT holder_kind, holder_id FROM store.holds WHERE pool = $1 AND sha256 = $2",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .fetch_all(db.pool())
    .await
    .expect("reads");
    holds.sort();
    assert_eq!(
        holds,
        [
            ("root".to_owned(), root.to_string()),
            ("yara_qa".to_owned(), recorded[0].to_string()),
        ]
    );
}

/// How a QA match is removed while the recorder renews it.
#[derive(Clone, Copy)]
enum Removal {
    Purge,
    Prune,
}

/// A QA match's renewal and its purge, or its prune, at once. Two roots hold the same file, whose
/// YARA results each have a match of the same QA rule: the first root's is recorded, and the second
/// root's renews it. Both the recorder (`lock_matches`) and the removal lock `yara.qa_matches` in
/// id order, and holds lock `store.objects` `FOR KEY SHARE`, so the two commit at the first try.
async fn a_renewal_and_a_removal_of_one_qa_match_both_commit(removal: Removal) {
    let yara = ace_mod_yara::MANIFEST.name;
    let mode = ace_core::modes::AnalysisMode {
        name: "qa".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![yara.to_owned()],
        disabled_modules: Vec::new(),
    };
    let core = Core::start_with(
        ace_core::eligibility::Catalog::new([ace_mod_yara::MANIFEST]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &[yara],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let bytes: &[u8] = b"xx QA ONLY xx, in two roots";
    let (first, sha256) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;
    let (second, _) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;
    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "yara").expect("a client");
    for _ in [first, second] {
        let scanned = lease_one(&scanner, yara).await;
        scanner
            .end(scanned.id, &yara_qa_match("invoice.pdf"))
            .await
            .expect("ends");
    }
    let worker = ace_core::yara_qa::recorder_worker(db.clone());
    let mut claimed = Vec::new();
    while let Some(task) = worker.claim().await.expect("claims") {
        claimed.push(task);
    }
    assert_eq!(claimed.len(), 2, "{claimed:?}");
    let at = claimed
        .iter()
        .position(|t| t.root == first)
        .expect("the first root's");
    let recorded = ace_core::yara_qa::record(&worker, &core.bucket, &claimed.remove(at))
        .await
        .expect("records");
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    let renewal = claimed.remove(0);
    assert_eq!(renewal.root, second);
    if let Removal::Prune = removal {
        sqlx::query("UPDATE yara.qa_matches SET expires_at = now() - interval '1 day'")
            .execute(db.pool())
            .await
            .expect("expires the match");
    }

    let deadlocks = deadlocks_counted(db).await;
    let mut holder = db.begin().await.expect("begins");
    sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
        .bind(ALERT_FILES)
        .bind(sha256.to_hex())
        .execute(holder.conn())
        .await
        .expect("holds the object's row");
    let bucket = core.bucket.clone();
    let renewed = tokio::spawn(async move {
        ace_core::yara_qa::record(&worker, &bucket, &renewal)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "the renewal").await;
    let removing = db.clone();
    let ids = recorded.clone();
    let removed = tokio::spawn(async move {
        let ids = &ids;
        removing
            .transaction(ace_core::db::Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    Ok::<_, ace_core::yara_qa::QaError>(match removal {
                        Removal::Purge => {
                            ace_core::yara_qa::purge_in(
                                tx,
                                "6a1d3b7e-2f4c-4e8a-9b0d-5c7e1f2a3b4c",
                                ace_core::yara_qa::PurgeTarget::Matches(ids),
                            )
                            .await?
                            .0
                        }
                        Removal::Prune => ace_core::yara_qa::prune_expired_in(tx).await?,
                    })
                })
            })
            .await
            .map(|removed| removed.len())
            .map_err(|e| format!("{e:#}"))
    });
    // the removal waits too, or, a prune, skips the match the renewal has locked and ends
    let started = std::time::Instant::now();
    while !removed.is_finished() && sessions_waiting(db).await < 2 {
        // hang guard: the removal reaches the lock it waits for, or its end, at once; this only
        // stops one that never does hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "the removal never waited or ended"
        );
        // polls pg_locks for the wait, the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    holder.rollback().await.expect("lets the object's row go");
    // hang guard: both go on once the object's row is let go, or Postgres's deadlock check aborts
    // one within its deadlock_timeout; this only stops a lost wake hanging the run
    let (renewed, removed) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(renewed, removed)
    })
    .await
    .expect("both end");
    assert_eq!(renewed.expect("doesn't panic"), Ok(recorded.clone()));
    let removed = removed.expect("doesn't panic").expect("removes");
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "the two waited in a cycle"
    );
    // a purge removes the renewed match after the renewal; a prune skips it, and the renewal keeps it
    let left: Vec<(i64, i32)> = sqlx::query_as("SELECT id, hit_count FROM yara.qa_matches")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    match removal {
        Removal::Purge => {
            assert_eq!(removed, 1);
            assert_eq!(left, []);
        }
        Removal::Prune => {
            assert_eq!(removed, 0);
            assert_eq!(left, [(recorded[0], 2)]);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_and_a_purge_of_one_qa_match_both_commit() {
    a_renewal_and_a_removal_of_one_qa_match_both_commit(Removal::Purge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renewal_and_a_prune_of_one_qa_match_both_commit() {
    a_renewal_and_a_removal_of_one_qa_match_both_commit(Removal::Prune).await;
}

/// Issue #55 (round 83 cycle): Recorder 1 runs `lock_matches` before Recorder 2 inserts and
/// commits match M2 on the same file, so Recorder 1 did not lock M2. A purge then locks M2 and
/// releases its hold (`UPDATE store.objects SET last_held_at = now()`). When holds locked
/// `store.objects` exclusively, Recorder 1 held the object lock while waiting on M2 and the purge
/// held M2 while waiting on the object, causing a 40P01 deadlock. With `FOR KEY SHARE` holds, the
/// purge's release does not wait on the recorder, so all three commit with zero deadlocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recorder_a_late_insert_and_a_purge_all_commit_without_deadlock() {
    let yara = ace_mod_yara::MANIFEST.name;
    let rule_a = ("qa_rule_a", "11111111-2222-4333-8444-555555555551");
    let rule_b = ("qa_rule_b", "11111111-2222-4333-8444-555555555552");
    let mode = ace_core::modes::AnalysisMode {
        name: "qa".to_owned(),
        module_groups: Vec::new(),
        enabled_modules: vec![yara.to_owned()],
        disabled_modules: Vec::new(),
    };
    let core = Core::start_with(
        ace_core::eligibility::Catalog::new([ace_mod_yara::MANIFEST]),
        ace_core::modes::Modes::ace3().with_mode(mode),
        &[yara],
        Duration::from_secs(30),
    )
    .await;
    let db = core.test_db.db();
    let bytes: &[u8] = b"xx QA ONLY xx, late insert and purge";
    let (seed_root, _) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;
    let (root1, _) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;
    let (root2, _) = common::root_with_bytes(&core, "qa", bytes, "invoice.pdf").await;

    let scanner =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "yara").expect("a client");
    for _ in 0..3 {
        let scanned = lease_one(&scanner, yara).await;
        let end = if scanned.root == seed_root {
            yara_qa_matches("invoice.pdf", &[rule_a])
        } else if scanned.root == root1 {
            yara_qa_matches("invoice.pdf", &[rule_a, rule_b])
        } else {
            yara_qa_matches("invoice.pdf", &[rule_b])
        };
        scanner.end(scanned.id, &end).await.expect("ends");
    }

    let worker = ace_core::yara_qa::recorder_worker(db.clone());
    let mut claimed = Vec::new();
    while let Some(task) = worker.claim().await.expect("claims") {
        claimed.push(task);
    }
    assert_eq!(claimed.len(), 3, "{claimed:?}");
    let take_root = |tasks: &mut Vec<ace_core::queue::Task>, root| {
        let at = tasks.iter().position(|t| t.root == root).expect("task");
        tasks.remove(at)
    };
    let seed_task = take_root(&mut claimed, seed_root);
    let task1 = take_root(&mut claimed, root1);
    let task2 = take_root(&mut claimed, root2);

    // Seed rule A so M1 exists for Recorder 1's lock_matches to block on.
    let m1_ids = ace_core::yara_qa::record(&worker, &core.bucket, &seed_task)
        .await
        .expect("seeds M1");
    assert_eq!(m1_ids.len(), 1);
    let m1 = m1_ids[0];

    let deadlocks = deadlocks_counted(db).await;

    // Park Recorder 1 inside lock_matches on M1 so its query snapshot predates Recorder 2's insert.
    let mut m1_holder = db.begin().await.expect("begins m1_holder");
    sqlx::query("SELECT 1 FROM yara.qa_matches WHERE id = $1 FOR UPDATE")
        .bind(m1)
        .execute(m1_holder.conn())
        .await
        .expect("locks M1");

    let worker1 = worker.clone();
    let bucket1 = core.bucket.clone();
    let recorder1 = tokio::spawn(async move {
        ace_core::yara_qa::record(&worker1, &bucket1, &task1)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "recorder 1 waiting in lock_matches on M1").await;

    // Recorder 2 inserts and commits M2 for rule B after Recorder 1's lock_matches snapshot started.
    let m2_ids = ace_core::yara_qa::record(&worker, &core.bucket, &task2)
        .await
        .expect("records M2");
    assert_eq!(m2_ids.len(), 1);
    let m2 = m2_ids[0];

    // Lock the shared file's `store.objects` row `FOR UPDATE` so Recorder 1 finishes `lock_matches`,
    // locks `root1`, upserts M1, and blocks inside M1's `bucket.hold_in` before reaching M2.
    let sha256_hex = Sha256(sha2::Sha256::digest(bytes).into()).to_hex();
    let mut object_holder = db.begin().await.expect("begins object_holder");
    sqlx::query("SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE")
        .bind(ALERT_FILES)
        .bind(&sha256_hex)
        .execute(object_holder.conn())
        .await
        .expect("locks store.objects");
    m1_holder.rollback().await.expect("releases M1");
    until_sessions_wait(db, 1, "recorder 1 waiting on store.objects in hold_in").await;

    // Spawn the purge of M2 while Recorder 1 is parked in `hold_in`: purge deletes M2 and then
    // blocks behind `object_holder` on `store.objects` in `release_in`.
    let purge_db = db.clone();
    let purge = tokio::spawn(async move {
        let ids = [m2];
        purge_db
            .transaction(ace_core::db::Isolation::ReadCommitted, |tx| {
                Box::pin(async move {
                    ace_core::yara_qa::purge_in(
                        tx,
                        rule_b.1,
                        ace_core::yara_qa::PurgeTarget::Matches(&ids),
                    )
                    .await
                    .map(|(removed, _)| removed.len())
                })
            })
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "purge waiting on store.objects in release_in").await;
    object_holder
        .rollback()
        .await
        .expect("releases store.objects");

    // hang guard: both finish once store.objects is released (or Postgres aborts one on deadlock_timeout)
    let (r1, purged) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(recorder1, purge)
    })
    .await
    .expect("both finish");
    let r1_ids = r1.expect("recorder1 did not panic").expect("records");
    assert_eq!(r1_ids.len(), 2, "{r1_ids:?}");
    assert_eq!(purged.expect("purge did not panic"), Ok(1));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "recorder 1, late insert, and purge must not deadlock"
    );
}

/// Issue #55, review round 1 (R1-1 cycle 1): `Api::land` puts an existing object and emits a
/// `file-collection-release` write that cancels the root's sole collection, while `end_action`
/// ends that same collection with the same existing bytes. With `Bucket::put_in` locking
/// `store.objects` `FOR KEY SHARE`, both reach their locks concurrently. `Api::land` must run
/// `writes::apply` before `hold_all_in` so both paths lock `queue.actions` before taking
/// `store.holds` rows for the root.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_landing_releasing_a_collection_and_its_end_action_with_shared_bytes_both_commit() {
    use ace_results::ObservableKind;
    use ace_sdk::actions::{ActionEnd, CollectedFile, CollectorStatus};
    use ace_sdk::writes::{FileCollection, FileCollectionRelease, Write, WriteKind};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    struct ReleasesAndAddsFile;

    impl Module for ReleasesAndAddsFile {
        const NAME: &'static str = "test_release_adds_file";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::FileLocation];
        const WRITES: &'static [Write] = &[FileCollection::WRITE, FileCollectionRelease::WRITE];
        const ADDS_FETCHED_FILES: bool = true;
        type Output = ace_sdk::example::LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(ReleasesAndAddsFile)
        }
    }

    impl Lookup for ReleasesAndAddsFile {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(
            &self,
            _: &TaskContext<()>,
        ) -> Result<Outcome<ace_sdk::example::LineStats>, ModuleError> {
            Err(ModuleError::other("ended directly by the test"))
        }
    }

    let module = ReleasesAndAddsFile::NAME;
    let collector_entry = FAKE_COLLECTOR.pool_entry();
    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let core = Core::start_configured(
        ace_core::eligibility::Catalog::new([ace_sdk::Manifest::lookup::<ReleasesAndAddsFile>()]),
        ace_core::modes::Modes::ace3(),
        &[module, collector_entry.as_str()],
        Duration::from_secs(30),
        move |config| config.actions(catalog),
    )
    .await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let bytes: &[u8] = b"existing bytes shared between land and end_action";
    let sha256 = core
        .bucket
        .put_bytes(ALERT_FILES, bytes, None)
        .await
        .expect("seeds existing object")
        .object
        .sha256;

    // Request a module-owned collection for `root` (asked_through_api = false) so releasing `root`
    // cancels the action in `writes::apply`.
    let root = root_of(&core, ObservableKind::FileLocation, &[LOCATION], module).await;
    let task_client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w-task").expect("a client");
    let ask_task = lease_one(&task_client, module).await;
    task_client
        .end(
            ask_task.id,
            &delay_with(vec![write(
                "file-collection",
                serde_json::json!({"collector": "fake_edr"}),
            )]),
        )
        .await
        .expect("requests collection");

    let collector_client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w-collector")
            .expect("a client");
    let leased_action = collector_client
        .lease_action(common::LEASE_WAIT)
        .await
        .expect("leases action")
        .expect("an action");
    let action_url = collector_client
        .action_upload_url(leased_action.id, &sha256, bytes.len() as u64)
        .await
        .expect("action upload url");
    upload_bytes(&collector_client, &action_url, dir.path(), bytes).await;

    let land_task = lease_one(&task_client, module).await;
    let task_url = task_client
        .upload_url(land_task.id, &sha256, bytes.len() as u64)
        .await
        .expect("task upload url");
    upload_bytes(&task_client, &task_url, dir.path(), bytes).await;
    let mut land_result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 5,
        first_line: ace_results::Bytes::new(b"land".to_vec()),
        truncated: false,
    })
    .to_raw()
    .expect("raw");
    land_result.files.push(
        serde_json::from_value(serde_json::json!({
            "path": "fetched.bin",
            "sha256": sha256.to_hex(),
            "size": bytes.len(),
        }))
        .expect("a file"),
    );
    let land_end = ace_sdk::wire::TaskEnd::Done {
        result: land_result,
        writes: vec![write(
            "file-collection-release",
            serde_json::json!({
                "collector": "fake_edr",
                "observables": [{"type": "file_location", "value": LOCATION}],
            }),
        )],
        probes: Default::default(),
        keep: true,
        keep_for_seconds: None,
    };
    let action_end = ActionEnd::FileCollection {
        status: CollectorStatus::Success,
        message: None,
        file: Some(CollectedFile {
            sha256,
            size: bytes.len() as u64,
            name: "evil.ps1".to_owned(),
        }),
    };

    let deadlocks = deadlocks_counted(db).await;

    // Lock the action_roots row so `Api::land` blocks inside `writes::apply` -> `release_collection`
    // before `cancel_in` locks `queue.actions`. On the buggy ordering (`hold_all_in` before
    // `writes::apply`), `Api::land` already holds `store.holds(sha, 'root', root)` when it blocks.
    let mut action_root_holder = db.begin().await.expect("begins holder");
    sqlx::query(
        "SELECT 1 FROM queue.action_roots WHERE action_id = $1 AND root_id = $2 FOR UPDATE",
    )
    .bind(leased_action.id)
    .bind(root)
    .execute(action_root_holder.conn())
    .await
    .expect("locks action_roots");

    let land = tokio::spawn(async move {
        task_client
            .end(land_task.id, &land_end)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "Api::land waiting on queue.action_roots").await;

    // `end_action` locks `queue.actions(A) FOR UPDATE` and then inserts `store.holds(sha, 'root', root)`.
    // On the buggy ordering it blocks on `Api::land`'s uncommitted hold; once fixed, `Api::land`
    // has not touched `store.holds` yet so `end_action` finishes immediately.
    let end_act = tokio::spawn(async move {
        collector_client
            .end_action(leased_action.id, &action_end)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    let started = std::time::Instant::now();
    while !end_act.is_finished() && sessions_waiting(db).await < 2 {
        // hang guard: `end_action` either commits immediately or blocks on `store.holds`; 60 s only
        // prevents a lost wake hanging the run
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "end_action never finished or waited"
        );
        // polls pg_locks / task completion for the state this waits for
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    action_root_holder
        .rollback()
        .await
        .expect("releases action_roots");

    // hang guard: both finish once action_roots is released (or Postgres aborts one on deadlock_timeout)
    let (land_res, act_res) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(land, end_act)
    })
    .await
    .expect("both finish");
    assert_eq!(land_res.expect("land did not panic"), Ok(()));
    assert_eq!(act_res.expect("end_action did not panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "Api::land and end_action must not deadlock on store.holds and queue.actions"
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds
         WHERE pool = $1 AND sha256 = $2 AND holder_kind = 'root' AND holder_id = $3",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .bind(root.to_string())
    .fetch_one(db.pool())
    .await
    .expect("counts root hold");
    assert_eq!(held, 1);
}

/// Issue #55, review round 1 (R1-1 cycle 2): two concurrent `end_action` calls collecting the same
/// existing bytes for overlapping roots attached in opposite chronological orders must sort their
/// root holds in canonical ascending root order so they never deadlock on `store.holds`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_end_actions_with_opposite_root_orders_both_commit() {
    use ace_results::ObservableKind;
    use ace_sdk::actions::{ActionEnd, CollectedFile, CollectorStatus};

    let core = asks_core().await;
    let db = core.test_db.db();
    let dir = tempfile::tempdir().expect("a directory");
    let bytes: &[u8] = b"existing bytes collected by two concurrent end_action calls";
    let sha256 = core
        .bucket
        .put_bytes(ALERT_FILES, bytes, None)
        .await
        .expect("seeds existing object")
        .object
        .sha256;

    let mut roots = [
        root_of(
            &core,
            ObservableKind::FileLocation,
            &[LOCATION],
            "test_file_collection",
        )
        .await,
        root_of(
            &core,
            ObservableKind::FileLocation,
            &[LOCATION],
            "test_file_collection",
        )
        .await,
        root_of(
            &core,
            ObservableKind::FileLocation,
            &[LOCATION],
            "test_file_collection",
        )
        .await,
    ];
    roots.sort_unstable();
    let [r_lo, r_mid, r_hi] = roots;

    let catalog =
        ace_core::actions::ActionCatalog::new(&[&FAKE_COLLECTOR, &FAKE_PROBE]).expect("a catalog");
    let analyst = serde_json::json!({"kind": "user", "id": uuid::Uuid::new_v4(), "name": "alice"});

    // Action 1 attaches [r_lo, r_mid, r_hi] in ascending order.
    let mut tx = db.begin().await.expect("begins");
    let (req1, _) = ace_core::actions::ask_for_collection(
        &mut tx,
        &catalog,
        &ace_core::actions::CollectionRequest {
            handler: "fake_edr",
            observable_type: "file_location",
            observable_value: "host-a@C:\\a.bin",
            roots: &[r_lo, r_mid, r_hi],
            requested_by: &analyst,
            user: None,
        },
    )
    .await
    .expect("creates action 1");
    let action1 = req1.id();
    // Action 2 attaches [r_hi, r_lo] in reverse chronological order.
    let (req2, _) = ace_core::actions::ask_for_collection(
        &mut tx,
        &catalog,
        &ace_core::actions::CollectionRequest {
            handler: "fake_edr",
            observable_type: "file_location",
            observable_value: "host-b@C:\\b.bin",
            roots: &[r_hi],
            requested_by: &analyst,
            user: None,
        },
    )
    .await
    .expect("creates action 2");
    let action2 = req2.id();
    sqlx::query(
        "INSERT INTO queue.action_roots (action_id, root_id, created_at)
         VALUES ($1, $2, now() + interval '1 second')",
    )
    .bind(action2)
    .bind(r_lo)
    .execute(tx.conn())
    .await
    .expect("attaches r_lo after r_hi on action 2");
    // Ensure action 1's created_at order matches [r_lo, r_mid, r_hi].
    for (idx, root) in [r_lo, r_mid, r_hi].iter().enumerate() {
        sqlx::query(
            "UPDATE queue.action_roots SET created_at = now() + make_interval(secs => $3)
             WHERE action_id = $1 AND root_id = $2",
        )
        .bind(action1)
        .bind(root)
        .bind(idx as f64)
        .execute(tx.conn())
        .await
        .expect("orders action 1 roots");
    }
    tx.commit().await.expect("commits");

    let c1 =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w-col-1").expect("a client");
    let c2 =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w-col-2").expect("a client");
    let a1 = c1
        .claim_action(action1)
        .await
        .expect("claims action 1")
        .expect("action 1");
    let a2 = c2
        .claim_action(action2)
        .await
        .expect("claims action 2")
        .expect("action 2");
    assert_eq!((a1.id, a2.id), (action1, action2));

    let url1 = c1
        .action_upload_url(action1, &sha256, bytes.len() as u64)
        .await
        .expect("url 1");
    upload_bytes(&c1, &url1, dir.path(), bytes).await;
    let url2 = c2
        .action_upload_url(action2, &sha256, bytes.len() as u64)
        .await
        .expect("url 2");
    upload_bytes(&c2, &url2, dir.path(), bytes).await;

    let end = ActionEnd::FileCollection {
        status: CollectorStatus::Success,
        message: None,
        file: Some(CollectedFile {
            sha256,
            size: bytes.len() as u64,
            name: "shared.bin".to_owned(),
        }),
    };
    let end1 = end.clone();
    let end2 = end;

    let deadlocks = deadlocks_counted(db).await;

    // Hold an uncommitted root hold on r_mid so action 1 takes r_lo and then parks before r_hi.
    let mut mid_holder = db.begin().await.expect("begins mid_holder");
    sqlx::query(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
         VALUES ($1, $2, 'root', $3, NULL)",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .bind(r_mid.to_string())
    .execute(mid_holder.conn())
    .await
    .expect("holds r_mid uncommitted");

    let t1 = tokio::spawn(async move {
        c1.end_action(action1, &end1)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 1, "action 1 waiting on r_mid hold").await;

    // Without sorting, action 2 takes r_hi first and then blocks on action 1's r_lo; releasing
    // mid_holder then lets action 1 advance to r_hi and hit 40P01. With sorting, action 2 blocks
    // on r_lo before touching r_hi.
    let t2 = tokio::spawn(async move {
        c2.end_action(action2, &end2)
            .await
            .map_err(|e| format!("{e:#}"))
    });
    until_sessions_wait(db, 2, "action 2 waiting on action 1's r_lo hold").await;

    mid_holder.rollback().await.expect("releases r_mid");

    // hang guard: both finish once r_mid is released (or Postgres aborts one on deadlock_timeout)
    let (r1, r2) = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(t1, t2) })
        .await
        .expect("both finish");
    assert_eq!(r1.expect("action 1 did not panic"), Ok(()));
    assert_eq!(r2.expect("action 2 did not panic"), Ok(()));
    assert_eq!(
        deadlocks_counted(db).await,
        deadlocks,
        "concurrent end_action calls must not deadlock on store.holds"
    );
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds
         WHERE pool = $1 AND sha256 = $2 AND holder_kind = 'root' AND holder_id = ANY($3)",
    )
    .bind(ALERT_FILES)
    .bind(sha256.to_hex())
    .bind(vec![r_lo.to_string(), r_mid.to_string(), r_hi.to_string()])
    .fetch_one(db.pool())
    .await
    .expect("counts root holds");
    assert_eq!(held, 3);
}
