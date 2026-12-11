//! Analysis cache inspection and safe batched invalidation tests (issue #79).

use std::collections::BTreeMap;
use std::time::Duration;

use ace_core::bucket::ALERT_FILES;
use ace_core::cache::{self, Activity, CacheSettings, EntryFilter, InvalidationScope, Keep};
use ace_core::db::Db;
use ace_core::testing::TestDb;
use ace_core::tree::{self, NewRoot};
use ace_results::types::rdap::RdapAnalysis;
use ace_results::{AlertPath, NewFile, ResultEnvelope, Sha256};

fn key_of(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn envelope(summary: &str) -> ResultEnvelope<serde_json::Value> {
    ResultEnvelope::new(RdapAnalysis::default())
        .with_summary(summary)
        .to_raw()
        .expect("raw")
}

async fn insert_entry(
    db: &Db,
    key_byte: u8,
    module: &str,
    observable_type: &str,
    observable_value: &str,
    ttl: Duration,
) -> i64 {
    let mut tx = db.begin().await.expect("begin");
    let res = envelope(&format!("{module}:{observable_value}"));
    let id = cache::keep(
        &mut tx,
        &Keep {
            key: key_of(key_byte),
            module,
            observable_type,
            observable_value,
            result: &res,
            file_paths: Vec::new(),
            ttl,
        },
    )
    .await
    .expect("keep");
    tx.commit().await.expect("commit");
    id
}

async fn expire_row(db: &Db, id: i64) {
    sqlx::query("UPDATE cache.results SET expires_at = now() - interval '1 hour' WHERE id = $1")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("expire");
}

#[tokio::test]
async fn summary_aggregates_active_entries_activity_and_probes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let _active_rdap_1 = insert_entry(
        db,
        1,
        "rdap_analyzer",
        "fqdn",
        "example.com",
        Duration::from_secs(3600),
    )
    .await;
    let _active_rdap_2 = insert_entry(
        db,
        2,
        "rdap_analyzer",
        "fqdn",
        "other.example",
        Duration::from_secs(3600),
    )
    .await;
    let expired_rdap = insert_entry(
        db,
        3,
        "rdap_analyzer",
        "fqdn",
        "stale.example",
        Duration::from_secs(3600),
    )
    .await;
    expire_row(db, expired_rdap).await;

    let _active_qr = insert_entry(
        db,
        4,
        "qrcode",
        "file",
        "a".repeat(64).as_str(),
        Duration::from_secs(3600),
    )
    .await;

    // Record probes for qrcode (has active entry) and ocr (no entries yet).
    {
        let mut tx = db.begin().await.expect("begin");
        let qr_probes = BTreeMap::from([
            ("tool:zbarimg".to_owned(), "0.23.92".to_owned()),
            ("library:opencv".to_owned(), "4.10.0".to_owned()),
        ]);
        cache::record_probes(&mut tx, "qrcode", &qr_probes)
            .await
            .expect("probes");
        let ocr_probes = BTreeMap::from([("tool:tesseract".to_owned(), "5.4.1".to_owned())]);
        cache::record_probes(&mut tx, "ocr", &ocr_probes)
            .await
            .expect("probes");
        tx.commit().await.expect("commit");
    }

    // Record cache.activity on a real root so the FK holds.
    {
        let mut tx = db.begin().await.expect("begin");
        let root = NewRoot::new("analysis");
        let root_id = root.id;
        tree::create_root(&mut tx, &root).await.expect("root");
        cache::count(
            &mut tx,
            root_id,
            "rdap_analyzer",
            Activity::Hit,
            Duration::from_millis(2),
        )
        .await
        .expect("hit");
        cache::count(
            &mut tx,
            root_id,
            "rdap_analyzer",
            Activity::Hit,
            Duration::from_millis(3),
        )
        .await
        .expect("hit");
        cache::count(
            &mut tx,
            root_id,
            "rdap_analyzer",
            Activity::Miss,
            Duration::from_millis(4),
        )
        .await
        .expect("miss");
        cache::count(
            &mut tx,
            root_id,
            "rdap_analyzer",
            Activity::Kept { bytes: 512 },
            Duration::ZERO,
        )
        .await
        .expect("kept");
        tx.commit().await.expect("commit");
    }

    let mut conn = db.pool().acquire().await.expect("acquire");
    let stats = cache::summary(&mut conn).await.expect("summary");
    let names: Vec<&str> = stats.iter().map(|m| m.module.as_str()).collect();
    assert_eq!(names, vec!["ocr", "qrcode", "rdap_analyzer"]);

    let ocr = &stats[0];
    assert_eq!(ocr.active_entries, 0);
    assert_eq!(ocr.active_bytes, 0);
    assert_eq!(ocr.hits, 0);
    assert_eq!(ocr.misses, 0);
    assert_eq!(
        ocr.probes.get("tool:tesseract").map(String::as_str),
        Some("5.4.1")
    );
    assert!(ocr.probes_reported_at.is_some());

    let qr = &stats[1];
    assert_eq!(qr.active_entries, 1);
    assert!(qr.active_bytes > 0);
    assert_eq!(
        qr.probes.get("tool:zbarimg").map(String::as_str),
        Some("0.23.92")
    );
    assert!(qr.probes_reported_at.is_some());

    let rdap = &stats[2];
    assert_eq!(rdap.active_entries, 2);
    assert!(rdap.active_bytes > 0);
    assert_eq!(rdap.hits, 2);
    assert_eq!(rdap.misses, 1);
    assert_eq!(rdap.writes, 1);
    assert_eq!(rdap.write_bytes, 512);
    assert!(rdap.probes.is_empty());
    assert!(rdap.probes_reported_at.is_none());
}

#[tokio::test]
async fn list_entries_filters_and_keyset_pages_active_rows() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let id1 = insert_entry(
        db,
        11,
        "rdap_analyzer",
        "fqdn",
        "alpha.example",
        Duration::from_secs(3600),
    )
    .await;
    let id2 = insert_entry(
        db,
        12,
        "rdap_analyzer",
        "fqdn",
        "beta_100%.example",
        Duration::from_secs(3600),
    )
    .await;
    let id3 = insert_entry(
        db,
        13,
        "nrd_analyzer",
        "fqdn",
        "gamma.example",
        Duration::from_secs(3600),
    )
    .await;
    let id4 = insert_entry(
        db,
        14,
        "phishkit_analyzer",
        "url",
        "https://ALPHA.example/login",
        Duration::from_secs(3600),
    )
    .await;
    let expired = insert_entry(
        db,
        15,
        "rdap_analyzer",
        "fqdn",
        "expired.example",
        Duration::from_secs(3600),
    )
    .await;
    expire_row(db, expired).await;

    let mut conn = db.pool().acquire().await.expect("acquire");

    // Keyset paging 2 at a time over all 4 active rows.
    let page1 = cache::list_entries(&mut conn, &EntryFilter::default(), None, 2)
        .await
        .expect("page1");
    assert_eq!(page1.entries.len(), 2);
    let cursor = page1.next_cursor.expect("has next page");

    let page2 = cache::list_entries(&mut conn, &EntryFilter::default(), Some(cursor), 2)
        .await
        .expect("page2");
    assert_eq!(page2.entries.len(), 2);
    assert_eq!(page2.next_cursor, None);

    let mut seen: Vec<i64> = page1
        .entries
        .iter()
        .chain(&page2.entries)
        .map(|e| e.id)
        .collect();
    seen.sort_unstable();
    let mut expected = vec![id1, id2, id3, id4];
    expected.sort_unstable();
    assert_eq!(
        seen, expected,
        "every active row appears once, no expired row"
    );

    // Verify descending order across pages.
    let all: Vec<_> = page1.entries.iter().chain(&page2.entries).collect();
    for pair in all.windows(2) {
        assert!(
            (pair[0].created_at, pair[0].id) > (pair[1].created_at, pair[1].id),
            "newest-first total order"
        );
    }

    // Filter by module.
    let by_mod = cache::list_entries(
        &mut conn,
        &EntryFilter {
            module: Some("rdap_analyzer"),
            ..Default::default()
        },
        None,
        50,
    )
    .await
    .expect("by_mod");
    assert_eq!(by_mod.entries.len(), 2);
    assert!(by_mod.entries.iter().all(|e| e.module == "rdap_analyzer"));

    // Filter by observable_type.
    let by_type = cache::list_entries(
        &mut conn,
        &EntryFilter {
            observable_type: Some("url"),
            ..Default::default()
        },
        None,
        50,
    )
    .await
    .expect("by_type");
    assert_eq!(by_type.entries.len(), 1);
    assert_eq!(by_type.entries[0].id, id4);

    // Filter by case-insensitive substring on observable_value.
    let by_val = cache::list_entries(
        &mut conn,
        &EntryFilter {
            observable_value: Some("alpha.example"),
            ..Default::default()
        },
        None,
        50,
    )
    .await
    .expect("by_val");
    assert_eq!(by_val.entries.len(), 2);

    // Wildcards % and _ in observable_value are escaped literally, not treated as SQL wildcards.
    // Insert decoy rows after the 4-row paging assertions above so unescaped wildcards would match
    // them (`beta-1000.example` matches unescaped `100%` and `beta_`; `path\to\file.example` tests `\`).
    let _decoy = insert_entry(
        db,
        16,
        "rdap_analyzer",
        "fqdn",
        "beta-1000.example",
        Duration::from_secs(3600),
    )
    .await;
    let id_backslash = insert_entry(
        db,
        17,
        "rdap_analyzer",
        "file_path",
        r"path\to\file.example",
        Duration::from_secs(3600),
    )
    .await;

    let literal_pct = cache::list_entries(
        &mut conn,
        &EntryFilter {
            observable_value: Some("100%"),
            ..Default::default()
        },
        None,
        50,
    )
    .await
    .expect("literal_pct");
    assert_eq!(literal_pct.entries.len(), 1);
    assert_eq!(literal_pct.entries[0].id, id2);

    let literal_underscore = cache::list_entries(
        &mut conn,
        &EntryFilter {
            observable_value: Some("beta_"),
            ..Default::default()
        },
        None,
        50,
    )
    .await
    .expect("literal_underscore");
    assert_eq!(literal_underscore.entries.len(), 1);
    assert_eq!(literal_underscore.entries[0].id, id2);

    let literal_backslash = cache::list_entries(
        &mut conn,
        &EntryFilter {
            observable_value: Some(r"\"),
            ..Default::default()
        },
        None,
        50,
    )
    .await
    .expect("literal_backslash");
    assert_eq!(literal_backslash.entries.len(), 1);
    assert_eq!(literal_backslash.entries[0].id, id_backslash);
}

#[tokio::test]
async fn invalidate_expires_matching_rows_by_scope_and_batches_cleanly() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    // Create today's daily partition first (as the scheduler does in production) so rows land in
    // their daily partition rather than results_p_catchall.
    let setup_maint = cache::maintain(db, &CacheSettings::default(), chrono::Utc::now(), false)
        .await
        .expect("maintain");
    assert!(
        setup_maint.problems.is_empty(),
        "{:?}",
        setup_maint.problems
    );

    // 1. Entry invalidation on a row with a held file in store.objects / store.holds.
    let sha = Sha256([0xab; 32]);
    let sha_hex = sha.to_hex();
    sqlx::query(
        "INSERT INTO store.objects (pool, sha256, size, state) VALUES ($1, $2, 17, 'present')",
    )
    .bind(ALERT_FILES)
    .bind(&sha_hex)
    .execute(db.pool())
    .await
    .expect("insert object");

    let entry_id = {
        let mut tx = db.begin().await.expect("begin");
        let res = ResultEnvelope::new(RdapAnalysis::default())
            .with_file(NewFile::new(
                AlertPath::new("out.txt").expect("path"),
                sha,
                17,
            ))
            .to_raw()
            .expect("raw");
        let id = cache::keep(
            &mut tx,
            &Keep {
                key: key_of(21),
                module: "qrcode",
                observable_type: "file",
                observable_value: &sha_hex,
                result: &res,
                file_paths: vec![0],
                ttl: Duration::from_secs(3600),
            },
        )
        .await
        .expect("keep");
        assert!(
            cache::find(&mut tx, &key_of(21))
                .await
                .expect("find")
                .is_some()
        );
        tx.commit().await.expect("commit");
        id
    };

    {
        let mut tx = db.begin().await.expect("begin");
        let n =
            cache::invalidate_batch_in(&mut tx, &InvalidationScope::Entry { id: entry_id }, 100)
                .await
                .expect("invalidate entry");
        assert_eq!(n, 1);
        assert!(
            cache::find(&mut tx, &key_of(21))
                .await
                .expect("find")
                .is_none(),
            "cache::find must miss immediately after invalidation"
        );
        // Repeating is a no-op.
        let again =
            cache::invalidate_batch_in(&mut tx, &InvalidationScope::Entry { id: entry_id }, 100)
                .await
                .expect("invalidate again");
        assert_eq!(again, 0);
        tx.commit().await.expect("commit");
    }

    // Store hold stays intact for bucket_gc, and partition maintenance runs cleanly.
    let holds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE holder_kind = 'cache' AND holder_id = $1",
    )
    .bind(entry_id.to_string())
    .fetch_one(db.pool())
    .await
    .expect("holds");
    assert_eq!(holds, 1);
    let maintained = cache::maintain(
        db,
        &CacheSettings::default(),
        chrono::Utc::now() + chrono::Duration::days(40),
        true,
    )
    .await
    .expect("maintain");
    assert!(maintained.problems.is_empty(), "{:?}", maintained.problems);
    assert!(
        !maintained.dropped.is_empty(),
        "daily partition with invalidated row is eligible for scheduled drop after retention"
    );

    // 2. ModuleObservable invalidates only that module for that observable.
    let _rdap_ex = insert_entry(
        db,
        22,
        "rdap_analyzer",
        "fqdn",
        "shared.example",
        Duration::from_secs(3600),
    )
    .await;
    let _nrd_ex = insert_entry(
        db,
        23,
        "nrd_analyzer",
        "fqdn",
        "shared.example",
        Duration::from_secs(3600),
    )
    .await;
    {
        let mut tx = db.begin().await.expect("begin");
        let n = cache::invalidate_batch_in(
            &mut tx,
            &InvalidationScope::ModuleObservable {
                module: "rdap_analyzer".to_owned(),
                observable_type: "fqdn".to_owned(),
                observable_value: "shared.example".to_owned(),
            },
            100,
        )
        .await
        .expect("invalidate module+obs");
        assert_eq!(n, 1);
        assert!(
            cache::find(&mut tx, &key_of(22))
                .await
                .expect("find")
                .is_none()
        );
        assert!(
            cache::find(&mut tx, &key_of(23))
                .await
                .expect("find")
                .is_some()
        );
        tx.commit().await.expect("commit");
    }

    // 3. Observable invalidates across all modules for that observable, leaving others active.
    let _other_mod_ex = insert_entry(
        db,
        24,
        "site_tagger",
        "fqdn",
        "shared.example",
        Duration::from_secs(3600),
    )
    .await;
    let _unrelated = insert_entry(
        db,
        25,
        "site_tagger",
        "fqdn",
        "keep.example",
        Duration::from_secs(3600),
    )
    .await;
    {
        let mut tx = db.begin().await.expect("begin");
        let n = cache::invalidate_batch_in(
            &mut tx,
            &InvalidationScope::Observable {
                observable_type: "fqdn".to_owned(),
                observable_value: "shared.example".to_owned(),
            },
            100,
        )
        .await
        .expect("invalidate obs");
        assert_eq!(n, 2, "both nrd_analyzer and site_tagger entries expired");
        assert!(
            cache::find(&mut tx, &key_of(23))
                .await
                .expect("find")
                .is_none()
        );
        assert!(
            cache::find(&mut tx, &key_of(24))
                .await
                .expect("find")
                .is_none()
        );
        assert!(
            cache::find(&mut tx, &key_of(25))
                .await
                .expect("find")
                .is_some()
        );
        tx.commit().await.expect("commit");
    }

    // 4. Module invalidation respects batch_size across consecutive transactions.
    for i in 0..5u8 {
        insert_entry(
            db,
            30 + i,
            "bulk_mod",
            "fqdn",
            &format!("bulk-{i}.example"),
            Duration::from_secs(3600),
        )
        .await;
    }
    let scope = InvalidationScope::Module {
        module: "bulk_mod".to_owned(),
    };
    let mut batches = Vec::new();
    loop {
        let mut tx = db.begin().await.expect("begin");
        let n = cache::invalidate_batch_in(&mut tx, &scope, 2)
            .await
            .expect("batch");
        tx.commit().await.expect("commit");
        batches.push(n);
        if n < 2 {
            break;
        }
    }
    assert_eq!(batches, vec![2, 2, 1]);
    // Unrelated module's row is still active.
    {
        let mut tx = db.begin().await.expect("begin");
        assert!(
            cache::find(&mut tx, &key_of(25))
                .await
                .expect("find")
                .is_some()
        );
    }
}

/// R1-1: a >4 KiB incompressible URL exceeds PostgreSQL's 2,704-byte B-tree v4 tuple limit, so
/// `results_observable_expires_idx` must index `analysis.value_hash(observable_value)` rather than
/// raw `observable_value`.
#[tokio::test]
async fn long_incompressible_url_is_kept_and_invalidated() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    // Build a deterministic >4 KiB incompressible URL so TOAST cannot shrink it under 2,704 bytes.
    let mut url = String::from("https://phish.example/redirect?token=");
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    for _ in 0..4200 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        url.push(ALPHABET[((state >> 58) & 0x3f) as usize] as char);
    }
    assert!(url.len() > 4096);

    let _id1 = insert_entry(
        db,
        41,
        "nrd_analyzer",
        "url",
        &url,
        Duration::from_secs(3600),
    )
    .await;
    let _id2 = insert_entry(
        db,
        42,
        "phishkit_analyzer",
        "url",
        &url,
        Duration::from_secs(3600),
    )
    .await;

    // ModuleObservable invalidates only nrd_analyzer.
    {
        let mut tx = db.begin().await.expect("begin");
        let n = cache::invalidate_batch_in(
            &mut tx,
            &InvalidationScope::ModuleObservable {
                module: "nrd_analyzer".to_owned(),
                observable_type: "url".to_owned(),
                observable_value: url.clone(),
            },
            100,
        )
        .await
        .expect("invalidate module+url");
        assert_eq!(n, 1);
        assert!(
            cache::find(&mut tx, &key_of(41))
                .await
                .expect("find")
                .is_none()
        );
        assert!(
            cache::find(&mut tx, &key_of(42))
                .await
                .expect("find")
                .is_some()
        );
        tx.commit().await.expect("commit");
    }

    // Observable invalidates the remaining phishkit_analyzer row.
    {
        let mut tx = db.begin().await.expect("begin");
        let n = cache::invalidate_batch_in(
            &mut tx,
            &InvalidationScope::Observable {
                observable_type: "url".to_owned(),
                observable_value: url,
            },
            100,
        )
        .await
        .expect("invalidate url");
        assert_eq!(n, 1);
        assert!(
            cache::find(&mut tx, &key_of(42))
                .await
                .expect("find")
                .is_none()
        );
        tx.commit().await.expect("commit");
    }
}

/// R1-2: `Db::migrate` builds and attaches missing `cache.results` child partition indexes
/// concurrently outside a transaction (including dropping an `INVALID` leftover child index),
/// marks all four parent indexes valid, and leaves the pool's `statement_timeout` intact.
#[tokio::test]
async fn migrate_attaches_partition_indexes_concurrently_and_recovers_invalid_child() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let pool = db.pool();

    // Create today's daily partition and populate it with two rows sharing a module.
    let now = chrono::Utc::now();
    let setup = cache::maintain(db, &CacheSettings::default(), now, false)
        .await
        .expect("maintain");
    assert!(setup.problems.is_empty(), "{:?}", setup.problems);
    let today_part = cache::partition_name(now.date_naive());
    let _r1 = insert_entry(
        db,
        51,
        "dup_mod",
        "fqdn",
        "one.example",
        Duration::from_secs(3600),
    )
    .await;
    let _r2 = insert_entry(
        db,
        52,
        "dup_mod",
        "fqdn",
        "two.example",
        Duration::from_secs(3600),
    )
    .await;

    // Simulate a database upgraded to migration 0109's ON ONLY parent indexes over pre-existing
    // populated partitions, plus an INVALID leftover child index from an interrupted build.
    sqlx::query(
        "DROP INDEX cache.results_created_id_idx,
                    cache.results_module_expires_idx,
                    cache.results_observable_expires_idx,
                    cache.results_id_idx",
    )
    .execute(pool)
    .await
    .expect("drop parent indexes");
    sqlx::raw_sql(include_str!("../migrations/0109_analysis_cache_index.sql"))
        .execute(pool)
        .await
        .expect("recreate ON ONLY parent indexes");

    // Force an INVALID child index with the expected child name by attempting a concurrent UNIQUE
    // index on `module`, which has duplicates, and pre-create one valid unattached child index to
    // verify Db::migrate() attaches it directly without dropping and rebuilding it (R2-8).
    let invalid_child = format!("{today_part}_id_idx");
    let failed = sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"CREATE UNIQUE INDEX CONCURRENTLY "{invalid_child}" ON cache."{today_part}" (module)"#
    )))
    .execute(pool)
    .await;
    assert!(
        failed.is_err(),
        "duplicate module must produce an INVALID index"
    );

    let valid_child = format!("{today_part}_created_id_idx");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"CREATE INDEX CONCURRENTLY "{valid_child}" ON cache."{today_part}" (created_at DESC, id DESC)"#
    )))
    .execute(pool)
    .await
    .expect("create valid unattached child index");

    let valid_child_oid_before: i64 = sqlx::query_scalar(
        "SELECT ic.oid::bigint
         FROM pg_catalog.pg_class ic
         JOIN pg_catalog.pg_namespace n ON n.oid = ic.relnamespace
         WHERE n.nspname = 'cache' AND ic.relname = $1",
    )
    .bind(&valid_child)
    .fetch_one(pool)
    .await
    .expect("valid child oid before");

    let child_valid_before: Option<bool> = sqlx::query_scalar(
        "SELECT idx.indisvalid
         FROM pg_catalog.pg_index idx
         JOIN pg_catalog.pg_class ic ON ic.oid = idx.indexrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = ic.relnamespace
         WHERE n.nspname = 'cache' AND ic.relname = $1",
    )
    .bind(&invalid_child)
    .fetch_optional(pool)
    .await
    .expect("check invalid child");
    assert_eq!(child_valid_before, Some(false));

    // Running Db::migrate() drops the INVALID leftover (logging WARN), attaches the valid
    // unattached child directly (preserving its OID), builds and attaches the remaining child
    // indexes concurrently (logging INFO progress), and marks all four parent indexes valid.
    let logs = ace_testkit::LogCapture::this_thread();
    db.migrate().await.expect("migrate attaches indexes");
    let log_text = logs.text();
    assert!(
        log_text.lines().any(|line| {
            line.contains("WARN")
                && line
                    .contains("dropping invalid analysis cache partition index before rebuilding")
                && line.contains(&format!("index=\"{invalid_child}\""))
        }),
        "expected WARN log naming {invalid_child}, got:\n{log_text}"
    );
    assert!(
        !log_text
            .lines()
            .any(|line| { line.contains("WARN") && line.contains(&valid_child) }),
        "valid unattached child {valid_child} must not be dropped, got:\n{log_text}"
    );
    assert!(
        log_text.lines().any(|line| {
            line.contains("INFO")
                && line.contains("waiting to attach missing analysis cache partition indexes")
        }),
        "expected INFO log before advisory lock, got:\n{log_text}"
    );
    assert!(
        log_text.lines().any(|line| {
            line.contains("INFO")
                && line.contains("attaching missing analysis cache partition indexes")
                && line.contains("count=")
        }),
        "expected INFO log starting attach loop, got:\n{log_text}"
    );
    assert!(
        log_text.lines().any(|line| {
            line.contains("INFO")
                && line.contains("attached missing analysis cache partition indexes")
                && line.contains("count=")
        }),
        "expected INFO log completing attach loop, got:\n{log_text}"
    );

    let valid_child_oid_after: i64 = sqlx::query_scalar(
        "SELECT ic.oid::bigint
         FROM pg_catalog.pg_class ic
         JOIN pg_catalog.pg_namespace n ON n.oid = ic.relnamespace
         WHERE n.nspname = 'cache' AND ic.relname = $1",
    )
    .bind(&valid_child)
    .fetch_one(pool)
    .await
    .expect("valid child oid after");
    assert_eq!(
        valid_child_oid_after, valid_child_oid_before,
        "valid unattached child index must be attached directly without rebuilding"
    );

    let invalid_parents: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text
         FROM pg_catalog.pg_index i
         JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'cache'
           AND c.relname IN (
               'results_created_id_idx',
               'results_module_expires_idx',
               'results_observable_expires_idx',
               'results_id_idx'
           )
           AND NOT i.indisvalid",
    )
    .fetch_all(pool)
    .await
    .expect("check parent validity");
    assert!(
        invalid_parents.is_empty(),
        "every parent index must be valid: {invalid_parents:?}"
    );

    // Pool connections still carry the configured 60s statement_timeout (never leaked 0).
    let timeout: String = sqlx::query_scalar("SHOW statement_timeout")
        .fetch_one(pool)
        .await
        .expect("show statement_timeout");
    assert_eq!(timeout, "1min");
}

/// R1-6: module batch invalidation orders by `expires_at DESC` so PostgreSQL streams from
/// `results_module_expires_idx` without re-sorting remaining rows on each batch.
#[tokio::test]
async fn invalidate_batch_module_orders_by_expires_at_desc() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let _short = insert_entry(
        db,
        61,
        "order_mod",
        "fqdn",
        "short.example",
        Duration::from_secs(600),
    )
    .await;
    let _longest = insert_entry(
        db,
        62,
        "order_mod",
        "fqdn",
        "longest.example",
        Duration::from_secs(7200),
    )
    .await;
    let _middle = insert_entry(
        db,
        63,
        "order_mod",
        "fqdn",
        "middle.example",
        Duration::from_secs(3600),
    )
    .await;

    let scope = InvalidationScope::Module {
        module: "order_mod".to_owned(),
    };

    // First batch of 1 expires the farthest expires_at (key 62), leaving 61 and 63 active.
    {
        let mut tx = db.begin().await.expect("begin");
        assert_eq!(
            cache::invalidate_batch_in(&mut tx, &scope, 1)
                .await
                .expect("batch 1"),
            1
        );
        assert!(
            cache::find(&mut tx, &key_of(62))
                .await
                .expect("f")
                .is_none()
        );
        assert!(
            cache::find(&mut tx, &key_of(63))
                .await
                .expect("f")
                .is_some()
        );
        assert!(
            cache::find(&mut tx, &key_of(61))
                .await
                .expect("f")
                .is_some()
        );
        tx.commit().await.expect("commit");
    }

    // Second batch expires middle (key 63), leaving short (key 61) active.
    {
        let mut tx = db.begin().await.expect("begin");
        assert_eq!(
            cache::invalidate_batch_in(&mut tx, &scope, 1)
                .await
                .expect("batch 2"),
            1
        );
        assert!(
            cache::find(&mut tx, &key_of(63))
                .await
                .expect("f")
                .is_none()
        );
        assert!(
            cache::find(&mut tx, &key_of(61))
                .await
                .expect("f")
                .is_some()
        );
        tx.commit().await.expect("commit");
    }

    // Third batch expires short (key 61).
    {
        let mut tx = db.begin().await.expect("begin");
        assert_eq!(
            cache::invalidate_batch_in(&mut tx, &scope, 1)
                .await
                .expect("batch 3"),
            1
        );
        assert!(
            cache::find(&mut tx, &key_of(61))
                .await
                .expect("f")
                .is_none()
        );
        tx.commit().await.expect("commit");
    }
}

/// R1-7: `module_active_stats` returns active entry count and bytes for a single module only.
#[tokio::test]
async fn module_active_stats_counts_only_active_rows_of_named_module() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    let _a1 = insert_entry(
        db,
        71,
        "stats_mod",
        "fqdn",
        "one.example",
        Duration::from_secs(3600),
    )
    .await;
    let _a2 = insert_entry(
        db,
        72,
        "stats_mod",
        "fqdn",
        "two.example",
        Duration::from_secs(3600),
    )
    .await;
    let expired = insert_entry(
        db,
        73,
        "stats_mod",
        "fqdn",
        "expired.example",
        Duration::from_secs(3600),
    )
    .await;
    expire_row(db, expired).await;
    let _other = insert_entry(
        db,
        74,
        "other_mod",
        "fqdn",
        "other.example",
        Duration::from_secs(3600),
    )
    .await;

    let mut conn = db.pool().acquire().await.expect("acquire");
    let stats = cache::module_active_stats(&mut conn, "stats_mod")
        .await
        .expect("stats");
    assert_eq!(stats.active_entries, 2);
    assert!(stats.active_bytes > 0);

    let empty = cache::module_active_stats(&mut conn, "missing_mod")
        .await
        .expect("empty");
    assert_eq!(empty.active_entries, 0);
    assert_eq!(empty.active_bytes, 0);
}

/// R1-18: malformed `cache.probes` JSON logs at WARN and falls back to an empty probe map without
/// failing `cache::summary`.
#[tokio::test]
async fn summary_logs_warn_and_falls_back_on_malformed_probes_json() {
    let test_db = TestDb::new().await;
    let db = test_db.db();

    sqlx::query(
        "INSERT INTO cache.probes (module, probes) VALUES ('corrupt_probes_mod', '[1,2]'::jsonb)",
    )
    .execute(db.pool())
    .await
    .expect("insert corrupt probes");

    let captured = ace_testkit::LogCapture::this_thread();
    let mut conn = db.pool().acquire().await.expect("acquire");
    let stats = cache::summary(&mut conn).await.expect("summary");
    let row = stats
        .iter()
        .find(|m| m.module == "corrupt_probes_mod")
        .expect("module present");
    assert!(row.probes.is_empty());
    assert!(row.probes_reported_at.is_some());
    let logs = captured.text();
    assert!(
        logs.lines()
            .any(|line| line.contains("WARN") && line.contains("stored cache probes didn't decode")),
        "expected WARN log, got: {logs}"
    );
}

/// Issue #55, review round 1 (R1-6): `cache::hold_files` is all-or-nothing across multi-file kept
/// results: a missing `store.objects` row or a `'deleting'` row returns `Ok(false)` and leaves
/// zero holds in `store.holds`, while all `'present'` rows return `Ok(true)` and hold every file.
#[tokio::test]
async fn hold_files_rejects_missing_or_deleting_files_without_partial_holds() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let new_root = NewRoot::new("analysis");
    let root = new_root.id;
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &new_root)
        .await
        .expect("creates root");
    tx.commit().await.expect("commits");

    let present_a = "1".repeat(64);
    let present_b = "2".repeat(64);
    let deleting = "3".repeat(64);
    let missing = "4".repeat(64);
    for (sha, state) in [
        (&present_a, "present"),
        (&present_b, "present"),
        (&deleting, "deleting"),
    ] {
        sqlx::query(
            "INSERT INTO store.objects (pool, sha256, size, state)
             VALUES ($1, $2, 16, $3::store.object_state)",
        )
        .bind(ALERT_FILES)
        .bind(sha)
        .bind(state)
        .execute(db.pool())
        .await
        .expect("inserts object");
    }

    let make_kept = |files: Vec<String>| cache::Kept {
        id: 1,
        envelope: envelope("kept"),
        file_paths: Vec::new(),
        files,
        created_at: chrono::Utc::now(),
    };
    let root_holds = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM store.holds
             WHERE pool = $1 AND holder_kind = 'root' AND holder_id = $2",
        )
        .bind(ALERT_FILES)
        .bind(root.to_string())
        .fetch_one(db.pool())
        .await
        .expect("counts holds")
    };

    // Present + missing row -> miss, zero partial holds.
    let mut tx = db.begin().await.expect("begins");
    let held = cache::hold_files(
        &mut tx,
        root,
        &make_kept(vec![present_a.clone(), missing.clone()]),
    )
    .await
    .expect("hold_files with missing");
    tx.commit().await.expect("commits");
    assert!(!held, "missing object must be a cache miss");
    assert_eq!(root_holds().await, 0, "no partial hold on missing object");

    // Present + deleting row -> miss, zero partial holds.
    let mut tx = db.begin().await.expect("begins");
    let held = cache::hold_files(
        &mut tx,
        root,
        &make_kept(vec![present_a.clone(), deleting.clone()]),
    )
    .await
    .expect("hold_files with deleting");
    tx.commit().await.expect("commits");
    assert!(!held, "deleting object must be a cache miss");
    assert_eq!(root_holds().await, 0, "no partial hold on deleting object");

    // Both present -> hit, both held.
    let mut tx = db.begin().await.expect("begins");
    let held = cache::hold_files(
        &mut tx,
        root,
        &make_kept(vec![present_a.clone(), present_b.clone()]),
    )
    .await
    .expect("hold_files with all present");
    tx.commit().await.expect("commits");
    assert!(held, "all present objects must succeed");
    assert_eq!(root_holds().await, 2);
}
