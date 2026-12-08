//! Integration tests for S3 config object loading and prefix syncing (`ace_store::s3_config`).
//!
//! Runs against the dev stack's SeaweedFS bucket (`ACE_RS_BUCKET_*`) during `make test`, or
//! against AWS Emulator with S3 bucket versioning enabled when `ACE_RS_TEST_S3_EMULATOR_ENDPOINT`
//! is set.

use ace_store::s3_config::testing::{
    delete_object, enable_versioning, ensure_bucket, put_object, test_target,
};
use ace_store::s3_config::{
    S3ConfigClient, S3ConfigError, S3Uri, SyncLimits, SyncState, fetch_object_blocking,
};

fn test_prefix() -> String {
    format!("s3-config-test-{}", uuid::Uuid::new_v4().simple())
}

#[tokio::test]
async fn fetch_object_and_fetch_if_changed_track_versions_and_bounds() {
    let (settings, bucket, supports_versioning) = test_target().expect("S3 test target");
    let client = S3ConfigClient::new(&settings).await.expect("S3 client");
    ensure_bucket(&client, &bucket).await.expect("bucket");
    if supports_versioning {
        enable_versioning(&client, &bucket)
            .await
            .expect("enable versioning");
    }

    let prefix = test_prefix();
    let key = format!("{prefix}/overlay.yaml");
    let uri = S3Uri {
        bucket: bucket.clone(),
        key: key.clone(),
    };

    let v1 = put_object(&client, &bucket, &key, b"modules: {}\n".to_vec())
        .await
        .expect("put v1");
    let fetched = client.fetch_object(&uri, 1024).await.expect("fetch v1");
    assert_eq!(fetched.bytes, b"modules: {}\n");
    if supports_versioning {
        assert!(
            fetched.version.version_id.is_some(),
            "versioned bucket must return a VersionId: {:?}",
            fetched.version
        );
        assert_eq!(fetched.version.version_id, v1.version_id);
    }

    // Blocking wrapper must work even when called from inside a Tokio runtime.
    let blocking = fetch_object_blocking(settings.clone(), uri.clone(), 1024)
        .expect("blocking fetch inside runtime");
    assert_eq!(blocking.bytes, b"modules: {}\n");

    // Unchanged object skips download.
    let unchanged = client
        .fetch_if_changed(&uri, Some(&fetched.version), 1024)
        .await
        .expect("head unchanged");
    assert!(unchanged.is_none(), "expected unchanged object to skip GET");

    // Updating the object produces a new version detected by fetch_if_changed.
    let v2 = put_object(
        &client,
        &bucket,
        &key,
        b"modules:\n  example:\n    enabled: true\n".to_vec(),
    )
    .await
    .expect("put v2");
    if supports_versioning {
        assert_ne!(
            v2.version_id, v1.version_id,
            "new put must yield a new VersionId"
        );
    }
    let updated = client
        .fetch_if_changed(&uri, Some(&fetched.version), 1024)
        .await
        .expect("fetch v2")
        .expect("expected changed object");
    assert_eq!(updated.bytes, b"modules:\n  example:\n    enabled: true\n");
    assert_ne!(updated.version, fetched.version);

    // Oversized object is refused with TooLarge.
    let too_large = client.fetch_object(&uri, 8).await;
    assert!(
        matches!(too_large, Err(S3ConfigError::TooLarge { limit: 8, .. })),
        "expected TooLarge, got {too_large:?}"
    );

    // Missing object returns an S3 GetObject error.
    let missing = S3Uri {
        bucket: bucket.clone(),
        key: format!("{prefix}/missing.yaml"),
    };
    let err = client.fetch_object(&missing, 1024).await;
    assert!(
        matches!(
            err,
            Err(S3ConfigError::S3 {
                operation: "GetObject",
                ..
            })
        ),
        "expected GetObject error, got {err:?}"
    );

    // Clean up test object.
    delete_object(&client, &bucket, &key)
        .await
        .expect("cleanup");
}

#[tokio::test]
async fn sync_prefix_downloads_updates_removes_and_enforces_limits() {
    let (settings, bucket, _) = test_target().expect("S3 test target");
    let client = S3ConfigClient::new(&settings).await.expect("S3 client");
    ensure_bucket(&client, &bucket).await.expect("bucket");

    let prefix_name = test_prefix();
    let prefix = S3Uri {
        bucket: bucket.clone(),
        key: format!("{prefix_name}/signatures"),
    };
    let k_a = format!("{prefix_name}/signatures/hunts/splunk/a.yaml");
    let k_b = format!("{prefix_name}/signatures/hunts/splunk/b.yaml");
    let k_c = format!("{prefix_name}/signatures/hunts/splunk/c.yaml");
    let k_list = format!("{prefix_name}/signatures/analyst_data/allow.yaml");

    put_object(&client, &bucket, &k_a, b"rule: a-v1\n".to_vec())
        .await
        .expect("put a");
    put_object(&client, &bucket, &k_b, b"rule: b-v1\n".to_vec())
        .await
        .expect("put b");
    put_object(&client, &bucket, &k_list, b"items: [one]\n".to_vec())
        .await
        .expect("put list");

    let dest = tempfile::tempdir().expect("temp dir");
    let mut state = SyncState::default();

    // Cold sync downloads all 3 files.
    let first = client
        .sync_prefix(&prefix, dest.path(), &mut state, SyncLimits::default())
        .await
        .expect("first sync");
    assert_eq!(first.downloaded, 3);
    assert_eq!(first.removed, 0);
    assert_eq!(first.unchanged, 0);
    assert_eq!(
        std::fs::read_to_string(dest.path().join("hunts/splunk/a.yaml")).unwrap(),
        "rule: a-v1\n"
    );
    assert_eq!(
        std::fs::read_to_string(dest.path().join("analyst_data/allow.yaml")).unwrap(),
        "items: [one]\n"
    );

    // Second sync with no changes downloads nothing.
    let second = client
        .sync_prefix(&prefix, dest.path(), &mut state, SyncLimits::default())
        .await
        .expect("second sync");
    assert_eq!(second.downloaded, 0);
    assert_eq!(second.removed, 0);
    assert_eq!(second.unchanged, 3);

    // Update a, add c, remove analyst_data/allow.yaml.
    put_object(&client, &bucket, &k_a, b"rule: a-v2\n".to_vec())
        .await
        .expect("put a v2");
    put_object(&client, &bucket, &k_c, b"rule: c-v1\n".to_vec())
        .await
        .expect("put c");
    delete_object(&client, &bucket, &k_list)
        .await
        .expect("delete list");

    let third = client
        .sync_prefix(&prefix, dest.path(), &mut state, SyncLimits::default())
        .await
        .expect("third sync");
    assert_eq!(third.downloaded, 2);
    assert_eq!(third.removed, 1);
    assert_eq!(third.unchanged, 1);
    assert_eq!(
        std::fs::read_to_string(dest.path().join("hunts/splunk/a.yaml")).unwrap(),
        "rule: a-v2\n"
    );
    assert_eq!(
        std::fs::read_to_string(dest.path().join("hunts/splunk/c.yaml")).unwrap(),
        "rule: c-v1\n"
    );
    assert!(
        !dest.path().join("analyst_data/allow.yaml").exists(),
        "deleted S3 object must be removed locally"
    );
    assert!(
        !dest.path().join("analyst_data").exists(),
        "empty parent directory must be pruned"
    );

    // Object count limit is enforced.
    let mut fresh = SyncState::default();
    let count_err = client
        .sync_prefix(
            &prefix,
            dest.path(),
            &mut fresh,
            SyncLimits {
                max_objects: 1,
                ..SyncLimits::default()
            },
        )
        .await;
    assert!(
        matches!(count_err, Err(S3ConfigError::SyncLimit { .. })),
        "expected SyncLimit, got {count_err:?}"
    );

    // Object byte limit is enforced.
    let size_err = client
        .sync_prefix(
            &prefix,
            dest.path(),
            &mut fresh,
            SyncLimits {
                max_object_bytes: 2,
                ..SyncLimits::default()
            },
        )
        .await;
    assert!(
        matches!(size_err, Err(S3ConfigError::TooLarge { limit: 2, .. })),
        "expected TooLarge, got {size_err:?}"
    );

    // Clean up test objects.
    for key in [&k_a, &k_b, &k_c] {
        delete_object(&client, &bucket, key).await.expect("cleanup");
    }
}
