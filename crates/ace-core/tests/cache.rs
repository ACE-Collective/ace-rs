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
