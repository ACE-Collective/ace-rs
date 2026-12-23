use crate::auth_and_users::{
    add_group_member_records_its_row, change_own_password_records_its_row,
    create_api_key_records_its_row, create_first_user_records_its_row,
    create_group_records_its_row, create_own_api_key_records_its_row, create_user_records_its_row,
    delete_group_records_its_row, login_records_its_row, logout_records_its_row,
    remove_group_member_records_its_row, reset_password_records_its_row,
    revoke_api_key_records_its_row, revoke_own_api_key_records_its_row,
    set_api_key_scope_records_its_row, set_own_api_key_scope_records_its_row,
    set_user_enabled_records_its_row, update_own_profile_records_its_row,
    update_user_records_its_row,
};
use crate::commands_and_graph::{cancel_command_records_its_row, start_command_records_its_row};
use crate::common::*;
use crate::events::{
    add_event_tags_records_its_row, add_threat_records_its_row, add_to_event_records_its_row,
    create_threat_type_records_its_row, delete_threat_type_records_its_row,
    edit_event_records_its_row, edit_of, remove_alerts_records_its_row,
    remove_threat_records_its_row, rename_threat_type_records_its_row,
    set_event_status_records_its_row,
};
use crate::lists_and_hunts::{
    add_list_entry_records_its_row, create_detection_records_its_row,
    delete_detection_records_its_row, delete_list_entry_records_its_row,
    edit_list_entry_records_its_row, record_hunt_run_records_its_row,
    set_detection_expiration_records_its_row, submit_hunt_records_its_row,
    sync_hunts_records_its_row, validate_hunt_records_its_row,
};
use crate::observable_comments::{
    add_observable_comment_records_its_row, delete_observable_comment_records_its_row,
    edit_observable_comment_records_its_row,
};
use crate::preferences_and_filters::{
    create_saved_filter_records_its_row, delete_saved_filter_records_its_row,
    reset_preference_records_its_row, seed_saved_filters_records_its_row,
    set_preference_records_its_row, set_quick_filters_records_its_row,
    update_saved_filter_records_its_row,
};
use crate::remediations::{
    cancel_file_collection_records_its_row, cancel_remediation_records_its_row,
    delete_file_collection_records_its_row, delete_remediation_records_its_row,
    download_file_collection_records_its_row, prune_file_collections_records_its_row,
    queue_remediations_records_its_row, request_file_collection_records_its_row,
    restore_remediation_records_its_row, retry_file_collection_records_its_row,
    retry_remediation_records_its_row,
};
use crate::svs_hosts::{
    create_test_host_records_its_row, delete_test_host_records_its_row,
    update_test_host_records_its_row,
};
use crate::svs_samples::{
    confirm_svs_sample_records_its_row, delete_svs_sample_records_its_row,
    download_svs_sample_records_its_row, download_svs_samples_records_its_row,
    relabel_svs_sample_records_its_row, reset_svs_sample_label_records_its_row,
    retire_svs_sample_records_its_row, unretire_svs_sample_records_its_row,
};
use crate::svs_validations::{
    download_svs_validation_records_its_row, prune_svs_validations_records_its_row,
    request_svs_validation_records_its_row,
};
use crate::verdicts::{
    clear_detection_verdict_records_its_row, confirm_detections_records_its_row,
    set_detection_verdict_records_its_row, set_detection_verdicts_records_its_row,
};
use crate::yara_qa::{
    download_qa_match_records_its_row, download_qa_matches_records_its_row,
    prune_qa_matches_records_its_row, purge_qa_matches_records_its_row,
};
use crate::{
    add_observable_tests, ai_tests, alert_automation_tests, alert_comment_tests, data_health_tests,
    directive_tests, manual_tests, ownership_tests, routing_tests, signature_tuning_tests,
    svs_attribution_tests, svs_catalog_tests, svs_results_tests, svs_runs_tests,
};

fn alice_json() -> Value {
    json!({"kind": "user", "id": Uuid::from_u128(1), "name": "alice"})
}

/// The functions in this crate's source that call `Gate::write` or `Gate::write_own`. Each must call it once, with its
/// own name as the action, so one row's action always names one function. A function that holds the
/// gate under another name isn't seen: this reads text.
fn write_functions() -> BTreeSet<String> {
    fn rust_files(directory: &Path, files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("reads the source") {
            let path = entry.expect("reads the source").path();
            if path.is_dir() {
                rust_files(&path, files);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    let pattern =
        regex::Regex::new(r"\bfn\s+(\w+)|\bgate\s*\.\s*write(?:_own)?\s*\(\s*&?\w+\s*,\s*([^,]*),")
            .expect("a valid pattern");
    let mut files = Vec::new();
    rust_files(&ace_testkit::manifest_dir().join("src"), &mut files);
    let mut functions = BTreeSet::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("reads the source");
        let code: String = source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut current = String::new();
        for found in pattern.captures_iter(&code) {
            if let Some(name) = found.get(1) {
                current = name.as_str().to_owned();
            } else {
                let action = found[2].trim();
                assert_eq!(
                    action,
                    format!("\"{current}\""),
                    "{}: {current} has to call Gate::write with its own name as the action",
                    file.display()
                );
                assert!(
                    functions.insert(current.clone()),
                    "{current} calls Gate::write twice, or two functions share its name"
                );
            }
        }
    }
    functions
}

/// Runs `test` on a thread of its own with an 8 MiB stack. The two tests that run every audited write in
/// turn poll one future through about 150 writes, and a debug build's frames for that come within a
/// tenth of a test thread's 2 MiB (measured 2026-11-22: both overflow at 1.8 MB).
fn on_a_large_stack<F, Fut>(test: F)
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(test());
        })
        .expect("a thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

const WRITES_NEED_A_TEST: &str = "a service function calls Gate::write without an audit test: add it \
     to every_write_function_has_an_audit_test and every_write_fails_when_its_audit_fails";

/// The Done check. Each function below runs one write and compares its whole row, and what it returns
/// is the action read from that row, so a function counts only when a row with its name was compared.
/// A new function that calls `Gate::write` fails this until it has one, and so does removing a line.
#[test]
fn every_write_function_has_an_audit_test() {
    on_a_large_stack(every_write_function_has_an_audit_test_in_turn);
}

async fn every_write_function_has_an_audit_test_in_turn() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let covered = BTreeSet::from([
        disposition_records_its_row(db).await,
        grant_records_its_row(db).await,
        revoke_records_its_row(db).await,
        create_first_user_records_its_row().await,
        create_user_records_its_row(db).await,
        set_user_enabled_records_its_row(db).await,
        reset_password_records_its_row(db).await,
        change_own_password_records_its_row(db).await,
        create_api_key_records_its_row(db).await,
        revoke_api_key_records_its_row(db).await,
        login_records_its_row(db).await,
        logout_records_its_row(db).await,
        submit_records_its_row(db).await,
        manual_tests::submit_manual_records_its_row(db).await,
        submit_collected_records_its_row(db).await,
        download_file_records_its_row(db).await,
        download_crash_records_its_row(db).await,
        archived_email_records_its_row(db).await,
        archived_email_by_hash_records_its_row(db).await,
        archived_email_download_records_its_row(db).await,
        download_qa_match_records_its_row(db).await,
        download_qa_matches_records_its_row(db).await,
        purge_qa_matches_records_its_row(db).await,
        prune_qa_matches_records_its_row(db).await,
        add_observable_comment_records_its_row(db).await,
        directive_tests::add_directives_records_its_row(db).await,
        add_observable_tests::add_observable_records_its_row(db).await,
        edit_observable_comment_records_its_row(db).await,
        delete_observable_comment_records_its_row(db).await,
        update_user_records_its_row(db).await,
        update_own_profile_records_its_row(db).await,
        create_group_records_its_row(db).await,
        delete_group_records_its_row(db).await,
        add_group_member_records_its_row(db).await,
        remove_group_member_records_its_row(db).await,
        set_api_key_scope_records_its_row(db).await,
        create_own_api_key_records_its_row(db).await,
        set_own_api_key_scope_records_its_row(db).await,
        revoke_own_api_key_records_its_row(db).await,
        set_preference_records_its_row(db).await,
        reset_preference_records_its_row(db).await,
        create_saved_filter_records_its_row(db).await,
        update_saved_filter_records_its_row(db).await,
        delete_saved_filter_records_its_row(db).await,
        set_quick_filters_records_its_row(db).await,
        seed_saved_filters_records_its_row(db).await,
        set_event_status_records_its_row(db).await,
        create_threat_type_records_its_row(db).await,
        rename_threat_type_records_its_row(db).await,
        delete_threat_type_records_its_row(db).await,
        add_threat_records_its_row(db).await,
        remove_threat_records_its_row(db).await,
        add_to_event_records_its_row(db).await,
        edit_event_records_its_row(db).await,
        remove_alerts_records_its_row(db).await,
        add_event_tags_records_its_row(db).await,
        start_command_records_its_row(db).await,
        cancel_command_records_its_row(db).await,
        add_list_entry_records_its_row(db).await,
        edit_list_entry_records_its_row(db).await,
        delete_list_entry_records_its_row(db).await,
        create_detection_records_its_row(db).await,
        delete_detection_records_its_row(db).await,
        set_detection_expiration_records_its_row(db).await,
        sync_hunts_records_its_row(db).await,
        record_hunt_run_records_its_row(db).await,
        submit_hunt_records_its_row(db).await,
        validate_hunt_records_its_row(db).await,
        queue_remediations_records_its_row(db).await,
        cancel_remediation_records_its_row(db).await,
        retry_remediation_records_its_row(db).await,
        restore_remediation_records_its_row(db).await,
        delete_remediation_records_its_row(db).await,
        request_file_collection_records_its_row(db).await,
        download_file_collection_records_its_row(db).await,
        cancel_file_collection_records_its_row(db).await,
        retry_file_collection_records_its_row(db).await,
        delete_file_collection_records_its_row(db).await,
        prune_file_collections_records_its_row(db).await,
        set_detection_verdict_records_its_row(db).await,
        clear_detection_verdict_records_its_row(db).await,
        set_detection_verdicts_records_its_row(db).await,
        confirm_detections_records_its_row(db).await,
        create_test_host_records_its_row(db).await,
        update_test_host_records_its_row(db).await,
        delete_test_host_records_its_row(db).await,
        relabel_svs_sample_records_its_row(db).await,
        reset_svs_sample_label_records_its_row(db).await,
        confirm_svs_sample_records_its_row(db).await,
        retire_svs_sample_records_its_row(db).await,
        unretire_svs_sample_records_its_row(db).await,
        delete_svs_sample_records_its_row(db).await,
        download_svs_sample_records_its_row(db).await,
        download_svs_samples_records_its_row(db).await,
        request_svs_validation_records_its_row(db).await,
        download_svs_validation_records_its_row(db).await,
        prune_svs_validations_records_its_row(db).await,
        svs_catalog_tests::store_svs_catalog_records_its_row(db).await,
        svs_catalog_tests::record_svs_catalog_error_records_its_row(db).await,
        svs_catalog_tests::retire_svs_catalog_repository_records_its_row(db).await,
        routing_tests::route_due_records_its_row(db).await,
        svs_runs_tests::register_svs_run_records_its_row(db).await,
        svs_runs_tests::start_svs_run_records_its_row(db).await,
        svs_runs_tests::svs_run_executed_records_its_row(db).await,
        svs_runs_tests::svs_run_cleanup_records_its_row(db).await,
        svs_runs_tests::cancel_svs_run_records_its_row(db).await,
        svs_runs_tests::end_svs_run_records_its_row(db).await,
        svs_runs_tests::run_svs_timers_records_its_row(db).await,
        svs_runs_tests::open_svs_maintenance_records_its_row(db).await,
        svs_runs_tests::end_svs_maintenance_records_its_row(db).await,
        svs_results_tests::set_svs_expectation_records_its_row(db).await,
        svs_results_tests::remove_svs_expectation_records_its_row(db).await,
        svs_results_tests::set_svs_ignore_records_its_row(db).await,
        svs_results_tests::remove_svs_ignore_records_its_row(db).await,
        svs_results_tests::set_svs_test_settings_records_its_row(db).await,
        svs_results_tests::remove_svs_test_settings_records_its_row(db).await,
        svs_results_tests::set_svs_test_exclusion_records_its_row(db).await,
        svs_results_tests::remove_svs_test_exclusion_records_its_row(db).await,
        svs_results_tests::compute_svs_result_records_its_row(db).await,
        svs_results_tests::add_svs_run_comment_records_its_row(db).await,
        svs_results_tests::update_svs_run_comment_records_its_row(db).await,
        svs_results_tests::delete_svs_run_comment_records_its_row(db).await,
        svs_results_tests::coverage::refresh_svs_coverage_records_its_row(db).await,
        svs_results_tests::coverage::record_svs_coverage_error_records_its_row(db).await,
        svs_results_tests::coverage::write_svs_coverage_snapshot_records_its_row(db).await,
        svs_results_tests::coverage::resolve_svs_worklist_row_records_its_row(db).await,
        svs_results_tests::coverage::reopen_svs_worklist_row_records_its_row(db).await,
        svs_results_tests::coverage::resolve_svs_worklist_rows_records_its_row(db).await,
        svs_attribution_tests::association::change_svs_association_records_its_row(db).await,
        svs_attribution_tests::association::release_alert_from_svs_records_its_row(db).await,
        svs_attribution_tests::association::set_alert_owner_records_its_row(db).await,
        ownership_tests::change_alert_owner_records_its_row(db).await,
        svs_attribution_tests::association::review::take_svs_runs_records_its_row(db).await,
        svs_attribution_tests::association::review::cancel_svs_runs_records_its_row(db).await,
        svs_attribution_tests::association::review::end_svs_runs_records_its_row(db).await,
        svs_attribution_tests::association::review::close_svs_runs_records_its_row(db).await,
        svs_attribution_tests::association::review::review_svs_run_records_its_row(db).await,
        ai_tests::ai_record_records_its_row(db).await,
        alert_automation_tests::run_alert_automation_records_its_row(db).await,
        alert_comment_tests::add_alert_comment_records_its_row(db).await,
        alert_comment_tests::edit_alert_comment_records_its_row(db).await,
        alert_comment_tests::delete_alert_comment_records_its_row(db).await,
        alert_comment_tests::revoke_activity_pin_records_its_row(db).await,
        signature_tuning_tests::request_signature_tuning_records_its_row(db).await,
        signature_tuning_tests::set_signature_tuning_state_records_its_row(db).await,
        signature_tuning_tests::withdraw_signature_tuning_request_records_its_row(db).await,
        signature_tuning_tests::request_monitor_tuning_records_its_row(db).await,
        data_health_tests::data_health_request_verification_records_its_row(db).await,
        data_health_tests::data_health_submit_alert_records_its_row(db).await,
        trigger_scheduled_task_records_its_row(db).await,
        invalidate_cache_records_its_row(db).await,
    ]);
    assert_eq!(covered, write_functions(), "{WRITES_NEED_A_TEST}");
}

pub(crate) async fn submit_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let actor = admin(db).await;
    let (submission, files) = submission(&bucket, b"hello").await;
    let source = "192.0.2.7".parse().expect("an address");
    let submitted = with_source_ip(
        Some(source),
        service(db).submit(&actor, &bucket, &submission, &files),
    )
    .await
    .expect("submits");
    let row = last_audit(db).await;
    let after = row.after.clone().expect("an after");
    assert!(after["event_time"].is_string(), "{after}");
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "submit".to_owned(),
            target: ("root".to_owned(), submitted.uuid.to_string()),
            before: None,
            after: Some(json!({
                "analysis_mode": "correlation",
                "event_time": after["event_time"],
                "observables": 1,
                "files": 1,
                "queued": submitted.queued.len(),
            })),
            details: json!({"title": "a submission"}),
        }
    );
    assert_eq!(src_ip_of_last(db).await.as_deref(), Some("192.0.2.7"));
    let by: Value =
        sqlx::query_scalar("SELECT submitted_by::jsonb FROM analysis.roots WHERE id = $1")
            .bind(submitted.uuid)
            .fetch_one(db.pool())
            .await
            .expect("the root");
    assert_eq!(by, boss_json(), "the root records who submitted it");

    // an actor without alert:create submits nothing and learns nothing, not even that a mode is wrong
    let outsider = user(UserId(Uuid::from_u128(0x5B)));
    let unknown: Submission = serde_json::from_value(json!({
        "description": "x",
        "analysis_mode": "no_such_mode",
    }))
    .expect("a submission");
    let roots = root_count(db).await;
    assert!(matches!(
        service(db).submit(&outsider, &bucket, &unknown, &[]).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service(db).submit(&actor, &bucket, &unknown, &[]).await,
        Err(ServiceError::InvalidRequest(why)) if why == "no analysis mode \"no_such_mode\""
    ));
    assert_eq!(root_count(db).await, roots);
    row.action
}

/// Only a collector has a class (PLAN.md 6.1, `Component::class`): `collector:<name>`, with a name.
#[test]
fn a_collector_s_class_is_collector() {
    let class = |name: &str| Component::new(name).expect("a name").class();
    assert_eq!(class("collector:journal"), Some("collector"));
    assert_eq!(class("collector:a:b"), Some("collector"));
    for none in [
        "collector",
        "collector:",
        "collectors:x",
        "scheduler:x",
        "hunter",
    ] {
        assert_eq!(class(none), None, "{none}");
    }
}

/// A collector's submission (PLAN.md 6.1): its root's row, as `collector:<name>`, which holds
/// `alert:create` through its class; a duplicate of its key writes nothing, not even an audit row.
pub(crate) async fn submit_collected_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let actor = Actor::Internal {
        id: Component::new("collector:journal").expect("valid"),
    };
    let (submission, files) = submission(&bucket, b"collected").await;
    let lifetime = ace_service::DEFAULT_KEY_LIFETIME;
    let collected = service(db)
        .submit_collected(
            &actor,
            &bucket,
            "journal",
            Some("mail/a"),
            lifetime,
            &submission,
            &Origin::default(),
            &files,
        )
        .await
        .expect("submits");
    let ace_service::Collected::Submitted(submitted) = collected else {
        panic!("{collected:?}");
    };
    let row = last_audit(db).await;
    let after = row.after.clone().expect("an after");
    assert_eq!(
        row,
        AuditRow {
            actor: json!({"kind": "internal", "id": "collector:journal"}),
            action: "submit_collected".to_owned(),
            target: ("root".to_owned(), submitted.uuid.to_string()),
            before: None,
            after: Some(json!({
                "analysis_mode": "correlation",
                "event_time": after["event_time"],
                "observables": 1,
                "files": 1,
                "queued": submitted.queued.len(),
            })),
            details: json!({"title": "a submission"}),
        }
    );
    let rows = audit_rows(db).await.len();
    let again = service(db)
        .submit_collected(
            &actor,
            &bucket,
            "journal",
            Some("mail/a"),
            lifetime,
            &submission,
            &Origin::default(),
            &files,
        )
        .await
        .expect("answered");
    assert_eq!(
        again,
        ace_service::Collected::Duplicate {
            root: submitted.uuid
        }
    );
    assert_eq!(
        audit_rows(db).await.len(),
        rows,
        "a duplicate writes no row"
    );
    row.action
}

pub(crate) async fn download_file_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let (root, observable) = file_alert(db, &bucket).await;
    let actor = admin(db).await;
    let download = service(db)
        .download_file(&actor, root, observable)
        .await
        .expect("may download");
    let sha256 = hex::encode(Sha256::digest(b"some file"));
    assert_eq!(
        (download.sha256.as_str(), download.path.as_str()),
        (sha256.as_str(), "mail/a.txt")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "download_file".to_owned(),
            target: ("observable".to_owned(), format!("{root}/{observable}")),
            before: None,
            after: None,
            details: json!({"sha256": sha256, "path": "mail/a.txt"}),
        }
    );
    assert_eq!(
        src_ip_of_last(db).await,
        None,
        "a call outside a request has no address"
    );

    // a read needs alert:read, and a refusal has no row
    let rows = audit_rows(db).await.len();
    let outsider = user(UserId(Uuid::from_u128(0x5C)));
    assert!(matches!(
        service(db).download_file(&outsider, root, observable).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service(db)
            .alerts(&outsider, &ace_service::AlertQuery::default(), None, None)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// A task of `crasher` on the file alert's file that failed with `error`, reading the file and a hash the
/// bucket never had, as the pool's supervisor ends one.
async fn failed_task(db: &Db, root: Uuid, observable: i64, module: &str, error: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, attempts, error, input_hashes)
         SELECT o.root_id, o.id, $3, 'failed', 3, $4, ARRAY[o.value, repeat('0', 64)]
         FROM analysis.observables o WHERE o.root_id = $1 AND o.id = $2
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(module)
    .bind(error)
    .fetch_one(db.pool())
    .await
    .expect("a failed task")
}

pub(crate) async fn download_crash_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let (root, observable) = file_alert(db, &bucket).await;
    let id = failed_task(db, root, observable, "crasher", "the module panicked: boom").await;
    let actor = admin(db).await;
    let source = "192.0.2.9".parse().expect("an address");
    let detail = with_source_ip(Some(source), service(db).download_crash(&actor, id))
        .await
        .expect("may download");
    let sha256 = hex::encode(Sha256::digest(b"some file"));
    assert_eq!(detail.crash.input_hashes, [sha256.clone(), "0".repeat(64)]);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "download_crash".to_owned(),
            target: ("task".to_owned(), id.to_string()),
            before: None,
            after: None,
            details: json!({
                "root": root,
                "module": "crasher",
                "inputs": [sha256, "0".repeat(64)],
            }),
        }
    );
    assert_eq!(src_ip_of_last(db).await.as_deref(), Some("192.0.2.9"));

    // it needs crash:read, which alert:read isn't, and a refusal or a missing task has no row
    let reader = UserId(Uuid::from_u128(0x5D));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    let rows = audit_rows(db).await.len();
    for refused in [
        service(db).download_crash(&user(reader), id).await,
        service(db).crash(&user(reader), id).await,
    ] {
        assert!(
            matches!(refused, Err(ServiceError::PermissionDenied { ref permission, .. })
                if permission.to_string() == "crash:read"),
            "{refused:?}"
        );
    }
    assert!(matches!(
        service(db).download_crash(&actor, id + 1000).await,
        Err(ServiceError::NotFound(why)) if why == format!("no failed task {}", id + 1000)
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// Archives an email with `message_id`, as the archiver would have.
async fn archived(
    archive: &ace_core::email_archive::EmailArchive,
    email: &[u8],
    message_id: &str,
) -> i64 {
    archive
        .seed(&ace_core::email_archive::Seed {
            email,
            message_id,
            insert_date: chrono::Utc::now().naive_utc(),
        })
        .await
        .expect("archives")
        .0
}

pub(crate) async fn archived_email_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let archive = email_archive(&bucket, db);
    let email = b"From: a@example.com\r\nMessage-ID: <archived@example.com>\r\n\r\nhi\r\n";
    let id = archived(&archive, email, "<archived@example.com>").await;
    let actor = admin(db).await;
    let source = "192.0.2.12".parse().expect("an address");
    // the Message-ID is normalized, as ace3's lookup normalizes it
    let read = with_source_ip(
        Some(source),
        service(db).archived_email(&actor, &archive, "archived@example.com"),
    )
    .await
    .expect("may read");
    assert_eq!(read.bytes, email);
    assert_eq!(read.archive_id, id);
    let sha256 = hex::encode(Sha256::digest(email));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "archived_email".to_owned(),
            target: ("archived_email".to_owned(), id.to_string()),
            before: None,
            after: None,
            details: json!({
                "message_id": "archived@example.com",
                "archive_id": id,
                "hash": sha256,
            }),
        }
    );
    assert_eq!(src_ip_of_last(db).await.as_deref(), Some("192.0.2.12"));

    // it needs email:read, which alert:read isn't; a refusal, a Message-ID the archive doesn't have
    // and a node with no key have no row
    let reader = UserId(Uuid::from_u128(0x5E));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    let rows = audit_rows(db).await.len();
    let refused = service(db)
        .archived_email(&user(reader), &archive, "<archived@example.com>")
        .await;
    assert!(
        matches!(refused, Err(ServiceError::PermissionDenied { ref permission, .. })
            if permission.to_string() == "email:read"),
        "{refused:?}"
    );
    assert!(matches!(
        service(db).archived_email(&actor, &archive, "<nothing@example.com>").await,
        Err(ServiceError::NotFound(why)) if why == "no archived email has message id <nothing@example.com>"
    ));
    let keyless = ace_core::email_archive::EmailArchive::new(
        db.clone(),
        bucket.clone(),
        ace_core::email_archive::ArchiveConfig::default(),
    );
    assert!(matches!(
        service(db).archived_email(&actor, &keyless, "<archived@example.com>").await,
        Err(ServiceError::Unconfigured(why)) if why.contains("no encryption key")
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn archived_email_by_hash_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let archive = email_archive(&bucket, db);
    let email = b"From: a@example.com\r\nMessage-ID: <by-hash@example.com>\r\n\r\nhi\r\n";
    let id = archived(&archive, email, "<by-hash@example.com>").await;
    let actor = admin(db).await;
    let sha256 = hex::encode(Sha256::digest(email));
    let read = service(db)
        .archived_email_by_hash(&actor, &archive, &sha256)
        .await
        .expect("may read");
    assert_eq!((read.bytes.as_slice(), read.archive_id), (&email[..], id));
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "archived_email_by_hash".to_owned(),
            target: ("archived_email".to_owned(), id.to_string()),
            before: None,
            after: None,
            details: json!({"archive_id": id, "hash": sha256}),
        }
    );
    // a refusal, a hash the archive doesn't have and one that isn't a hash have no row
    let reader = UserId(Uuid::from_u128(0x5F));
    grant(db, &Holder::User(reader), "alert", "read", Effect::Allow).await;
    let rows = audit_rows(db).await.len();
    assert!(matches!(
        service(db)
            .archived_email_by_hash(&user(reader), &archive, &sha256)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service(db)
            .archived_email_by_hash(&actor, &archive, &"0".repeat(64))
            .await,
        Err(ServiceError::NotFound(_))
    ));
    for bad in [sha256.to_uppercase(), "x".to_owned()] {
        assert!(matches!(
            service(db)
                .archived_email_by_hash(&actor, &archive, &bad)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn archived_email_download_records_its_row(db: &Db) -> String {
    let (bucket, _cache) = bucket(db).await;
    let archive = email_archive(&bucket, db);
    let first = b"Message-ID: <bulk@example.com>\r\n\r\nfirst\r\n";
    let second = b"Message-ID: <bulk@example.com>\r\n\r\nsecond\r\n";
    let one = archived(&archive, first, "<bulk@example.com>").await;
    let two = archived(&archive, second, "<bulk@example.com>").await;
    let actor = admin(db).await;
    let asked = [
        "bulk@example.com".to_owned(),
        "<never@example.com>".to_owned(),
    ];
    let download = service(db)
        .archived_email_download(&actor, &archive, &asked)
        .await
        .expect("may download");
    assert_eq!(download.found.len(), 1);
    assert_eq!(
        download.found[0].copies.len(),
        2,
        "both emails of the Message-ID"
    );
    assert_eq!(
        download.skipped,
        [(1, "<never@example.com>".to_owned(), "not_archived")]
    );
    let opened = service(db)
        .open_archived_copy(&archive, &download.found[0].copies[1])
        .await
        .expect("opens");
    assert!(opened == first || opened == second);
    let (h1, h2) = (
        hex::encode(Sha256::digest(first)),
        hex::encode(Sha256::digest(second)),
    );
    let row = last_audit(db).await;
    assert_eq!(row.action, "archived_email_download");
    assert_eq!(row.target.0, "archived_emails");
    let mut ids: Vec<String> = row.target.1.split(',').map(str::to_owned).collect();
    ids.sort();
    let mut want = vec![one.to_string(), two.to_string()];
    want.sort();
    assert_eq!(ids, want);
    let mut hashes: Vec<String> =
        serde_json::from_value(row.details["hashes"].clone()).expect("hashes");
    hashes.sort();
    let mut expected = vec![h1, h2];
    expected.sort();
    assert_eq!(hashes, expected);
    assert_eq!(row.details["message_ids"], 2);

    // none of them archived, a refusal and a request past its limits have no row
    let rows = audit_rows(db).await.len();
    assert!(matches!(
        service(db)
            .archived_email_download(&actor, &archive, &["<never@example.com>".to_owned()])
            .await,
        Err(ServiceError::NotFound(_))
    ));
    let many: Vec<String> = (0..1001).map(|i| format!("<{i}@example.com>")).collect();
    for bad in [
        Vec::new(),
        many,
        vec![" ".to_owned()],
        vec!["x".repeat(999)],
    ] {
        assert!(matches!(
            service(db)
                .archived_email_download(&actor, &archive, &bad)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

/// The lookup lists every email of each Message-ID in request order, newest first, each once, with
/// its size, and counts the ones the bucket no longer has as expired (ace3 e7cd8be8).
#[tokio::test]
async fn an_archive_lookup_lists_every_copy_and_counts_the_expired() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let (bucket, _cache) = bucket(db).await;
    let archive = email_archive(&bucket, db);
    let actor = admin(db).await;
    let old = b"Message-ID: <many@example.com>\r\n\r\nold\r\n";
    let new = b"Message-ID: <many@example.com>\r\n\r\nnew\r\n";
    let gone = b"Message-ID: <gone@example.com>\r\n\r\ngone\r\n";
    let at = |days: i64| chrono::Utc::now().naive_utc() - chrono::Duration::days(days);
    for (email, message_id, days) in [
        (&old[..], "<many@example.com>", 3),
        (&new[..], "<many@example.com>", 1),
        // the same email archived again under the Message-ID is one copy, at its last time
        (&old[..], "<many@example.com>", 2),
        (&gone[..], "<gone@example.com>", 1),
    ] {
        archive
            .seed(&ace_core::email_archive::Seed {
                email,
                message_id,
                insert_date: at(days),
            })
            .await
            .expect("archives");
    }
    // the bucket loses the third email's object, as when its week was dropped
    sqlx::query(
        "UPDATE store.objects SET state = 'deleting' WHERE pool = 'email_archive' AND sha256 =
         (SELECT object_sha256 FROM email_archive.archive WHERE message_id_hash = $1)",
    )
    .bind(ace_core::email_archive::value_hash("<gone@example.com>"))
    .execute(db.pool())
    .await
    .expect("expires");
    let found = service(db)
        .archived_email_copies(
            &actor,
            &[
                " many@example.com ".to_owned(),
                "<gone@example.com>".to_owned(),
                "<never@example.com>".to_owned(),
            ],
        )
        .await
        .expect("looks up");
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].message_id, "<many@example.com>");
    let hashes: Vec<String> = found[0].copies.iter().map(|c| c.hash.clone()).collect();
    assert_eq!(
        hashes,
        [
            hex::encode(Sha256::digest(new)),
            hex::encode(Sha256::digest(old))
        ],
        "newest first, each email once"
    );
    assert_eq!(found[0].copies[1].size, Some(old.len() as i64));
    assert_eq!(
        (found[1].copies.len(), found[1].expired),
        (0, 1),
        "archived, and expired since"
    );
    assert_eq!((found[2].copies.len(), found[2].expired), (0, 0));
    // a lookup opens nothing, so it has no audit row
    assert!(audit_rows(db).await.is_empty());

    // a download past ace3's caps is refused with no row: rows of more emails than a zip holds, then
    // of more bytes, sharing one object, which is all the caps read
    let copies = |message_id: &str, count: i64, size: i64| {
        sqlx::query(
            "INSERT INTO email_archive.archive
                 (message_id_hash, hash, object_sha256, insert_date, root_id, observable_id, size)
             SELECT $1, sha256(convert_to($2 || n::text, 'UTF8')), a.object_sha256,
                    a.insert_date, a.root_id, 0, $4
             FROM generate_series(1, $3) n,
                  (SELECT * FROM email_archive.archive ORDER BY archive_id LIMIT 1) a",
        )
        .bind(ace_core::email_archive::value_hash(message_id))
        .bind(message_id.to_owned())
        .bind(count)
        .bind(size)
        .execute(db.pool())
    };
    copies("<crowd@example.com>", 501, 1).await.expect("seeds");
    copies("<huge@example.com>", 2, 600 << 20)
        .await
        .expect("seeds");
    for (message_id, why) in [
        ("<crowd@example.com>", "501 emails is more than 500"),
        (
            "<huge@example.com>",
            "1258291200 bytes is more than 1073741824",
        ),
    ] {
        let refused = service(db)
            .archived_email_download(&actor, &archive, &[message_id.to_owned()])
            .await;
        assert!(
            matches!(&refused, Err(ServiceError::TooLarge(text)) if text.starts_with(why)),
            "{refused:?}"
        );
    }
    assert!(audit_rows(db).await.is_empty());
}

#[tokio::test]
async fn detection_points_page_through_every_alert_s_detections_once_while_more_arrive() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (one, first) = detected(db, true, "first").await;
    let (_, hidden) = detected(db, false, "on a root that isn't an alert").await;
    let (two, second) = detected(db, true, "<script>alert(1)</script>").await;
    let observable: i64 =
        sqlx::query_scalar("SELECT id FROM analysis.observables WHERE root_id = $1")
            .bind(one)
            .fetch_one(db.pool())
            .await
            .expect("the fqdn");
    let third = detection_on(db, one, observable, "third").await;

    let all = DetectionPointFilter::default();
    let page = service
        .detection_points(&actor, &all, Some(2), None)
        .await
        .expect("lists");
    let ids = |page: &ace_service::DetectionPointPage| {
        page.detections.iter().map(|d| d.id).collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&page),
        [first, second],
        "oldest first, and only alerts'"
    );
    assert_eq!(page.next, Some(second));
    let listed = &page.detections[1];
    assert_eq!(listed.alert, two);
    assert_eq!(
        listed.description, "<script>alert(1)</script>",
        "data, unchanged"
    );
    assert_eq!(listed.details, Some(json!({"rule": "<b>x</b>"})));
    assert_eq!(listed.module.as_deref(), Some("rdap_analyzer"));
    assert_eq!(
        listed
            .observable
            .as_ref()
            .map(|(_, kind, value)| (kind.as_str(), value.as_str())),
        Some(("fqdn", "evil.example.com"))
    );

    // one that arrives while a puller pages is on a later page, and nothing repeats
    let (_, fourth) = detected(db, true, "arrived while paging").await;
    let rest = service
        .detection_points(&actor, &all, Some(2), page.next)
        .await
        .expect("lists");
    assert_eq!(ids(&rest), [third, fourth]);
    assert_eq!(rest.next, None, "a full last page says it's the last");
    let past = service
        .detection_points(&actor, &all, Some(2), Some(fourth))
        .await
        .expect("lists");
    assert_eq!((ids(&past), past.next), (Vec::new(), None));
    assert!(![&page, &rest].iter().any(|p| ids(p).contains(&hidden)));

    let of_one = DetectionPointFilter {
        alert: Some(one),
        ..DetectionPointFilter::default()
    };
    let page = service
        .detection_points(&actor, &of_one, None, None)
        .await
        .expect("lists");
    assert_eq!(ids(&page), [first, third]);
    assert_eq!(page.next, None);

    for limit in [0, ace_service::MAX_DETECTIONS_PAGE + 1] {
        assert!(matches!(
            service
                .detection_points(&actor, &all, Some(limit), None)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    let missing = DetectionPointFilter {
        alert: Some(Uuid::nil()),
        ..DetectionPointFilter::default()
    };
    assert!(matches!(
        service.detection_points(&actor, &missing, None, None).await,
        Err(ServiceError::NotFound(_))
    ));
    // alert:read is what it needs
    let reader = user(UserId(Uuid::from_u128(0xDE7)));
    exists(db, &Holder::User(UserId(Uuid::from_u128(0xDE7)))).await;
    assert!(matches!(
        service.detection_points(&reader, &all, None, None).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    grant(
        db,
        &Holder::User(UserId(Uuid::from_u128(0xDE7))),
        "alert",
        "read",
        Effect::Allow,
    )
    .await;
    let audit = audit_rows(db).await.len();
    assert_eq!(
        service
            .detection_points(&reader, &all, Some(1), None)
            .await
            .expect("lists")
            .detections[0]
            .id,
        first
    );
    assert_eq!(audit_rows(db).await.len(), audit, "a read writes no row");
}

#[tokio::test]
async fn crashes_are_failed_tasks() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (bucket, _cache) = bucket(db).await;
    let actor = admin(db).await;
    let (root, file) = file_alert(db, &bucket).await;
    let (other, other_file) = file_alert(db, &bucket).await;
    let hostile = "the module panicked: <script>alert(1)</script> in \"../../etc/passwd\"";
    let first = failed_task(db, root, file, "crasher", hostile).await;
    let second = failed_task(db, other, other_file, "crasher", "killed by SIGKILL").await;
    let third = failed_task(db, root, file, "hanger", "ran past its deadline").await;
    // a task that isn't failed isn't listed
    let done: i64 = sqlx::query_scalar(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state, error)
         VALUES ($1, $2, 'fine', 'done', 'an error a done task kept') RETURNING id",
    )
    .bind(root)
    .bind(file)
    .fetch_one(db.pool())
    .await
    .expect("a done task");
    // the oldest failure first, so the order is by when each failed and not by id
    for (id, ago) in [(second, 3), (first, 2), (third, 1)] {
        sqlx::query(
            "UPDATE queue.tasks SET updated_at = now() - make_interval(mins => $2) WHERE id = $1",
        )
        .bind(id)
        .bind(ago)
        .execute(db.pool())
        .await
        .expect("ages");
    }
    let ids = |page: &ace_service::CrashPage| page.crashes.iter().map(|c| c.id).collect::<Vec<_>>();
    let all = service
        .crashes(&actor, &CrashFilter::default(), None, None)
        .await
        .expect("lists");
    assert_eq!(ids(&all), [third, first, second]);
    assert_eq!(all.next, None);
    let listed = &all.crashes[1];
    assert_eq!(listed.error, hostile, "the error is data, unchanged");
    assert_eq!(
        (
            listed.root,
            listed.module.as_str(),
            listed.observable_type.as_str()
        ),
        (root, "crasher", "file")
    );
    assert!(listed.alerted);
    assert_eq!((listed.attempts, listed.max_attempts), (3, 3));

    let by_root = CrashFilter {
        root: Some(root),
        ..CrashFilter::default()
    };
    let page = service
        .crashes(&actor, &by_root, None, None)
        .await
        .expect("lists");
    assert_eq!(ids(&page), [third, first]);
    let by_module = CrashFilter {
        module: Some("crasher".to_owned()),
        ..CrashFilter::default()
    };
    let page = service
        .crashes(&actor, &by_module, None, None)
        .await
        .expect("lists");
    assert_eq!(ids(&page), [first, second]);
    let both = CrashFilter {
        root: Some(other),
        module: Some("hanger".to_owned()),
    };
    let page = service
        .crashes(&actor, &both, None, None)
        .await
        .expect("lists");
    assert_eq!(ids(&page), Vec::<i64>::new());

    let page = service
        .crashes(&actor, &CrashFilter::default(), Some(2), None)
        .await
        .expect("lists");
    assert_eq!((ids(&page), page.next), (vec![third, first], Some(first)));
    let page = service
        .crashes(&actor, &CrashFilter::default(), Some(2), page.next)
        .await
        .expect("lists");
    assert_eq!((ids(&page), page.next), (vec![second], None));
    for limit in [0, MAX_CRASHES_PAGE + 1] {
        assert!(matches!(
            service
                .crashes(&actor, &CrashFilter::default(), Some(limit), None)
                .await,
            Err(ServiceError::InvalidRequest(_))
        ));
    }
    assert!(matches!(
        service.crashes(&actor, &CrashFilter::default(), None, Some(done)).await,
        Err(ServiceError::InvalidRequest(why)) if why == format!("the cursor {done} names no failed task")
    ));

    let detail = service.crash(&actor, first).await.expect("reads");
    assert_eq!(detail.crash, all.crashes[1]);
    assert_eq!(detail.paths, ["mail/a.txt"]);
    assert_eq!(detail.root_title, "a submission");
    assert_eq!(detail.analysis_mode, "correlation");
    let sha256 = hex::encode(Sha256::digest(b"some file"));
    assert_eq!(
        detail.inputs,
        [
            CrashInput {
                sha256,
                size: Some(9),
                // its type's, and no type step ran on it here
                mime_type: None,
            },
            CrashInput {
                sha256: "0".repeat(64),
                size: None,
                mime_type: None,
            },
        ]
    );
    assert!(matches!(
        service.crash(&actor, done).await,
        Err(ServiceError::NotFound(why)) if why == format!("no failed task {done}")
    ));

    // reads need crash:read and write no row
    let rows = audit_rows(db).await.len();
    let outsider = user(UserId(Uuid::from_u128(0x5E)));
    assert!(matches!(
        service
            .crashes(&outsider, &CrashFilter::default(), None, None)
            .await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert!(matches!(
        service.crash(&outsider, first).await,
        Err(ServiceError::PermissionDenied { .. })
    ));
    assert_eq!(audit_rows(db).await.len(), rows);
}

/// The crash list's statement before issue #30, for the equivalence test.
const FAILED_TASKS_BEFORE: &str = "SELECT t.id, t.root_id, r.alerted_at IS NOT NULL, t.module,
           t.observable_id, o.type, o.value, t.attempts, t.max_attempts,
           coalesce(t.error, ''), t.input_hashes, t.created_at, t.updated_at
    FROM queue.tasks t
    JOIN analysis.observables o
      ON o.root_id = t.root_id AND o.id = t.observable_id
    JOIN analysis.roots r ON r.id = t.root_id
    WHERE t.state = 'failed'
      AND ($2::uuid IS NULL OR t.root_id = $2)
      AND ($3::text IS NULL OR t.module = $3)
      AND ($4::bigint IS NULL OR (t.updated_at, t.id) <
           (SELECT a.updated_at, a.id FROM queue.tasks a WHERE a.id = $4))
    ORDER BY t.updated_at DESC, t.id DESC
    LIMIT $1";

/// A root of `observables` addresses, with a failed task of `module` on the last `failed`, which
/// failed up to 6 minutes ago, some at the same time; and its id. The last: a scan of the root's
/// observables in id order stops at a task's own, so tasks on the first observables would hide a
/// scan of the whole root.
async fn root_with_failures(db: &Db, observables: i64, failed: i64, module: &str) -> Uuid {
    let root = Uuid::new_v4();
    sqlx::query(
        "WITH root AS (
             INSERT INTO analysis.roots (id, analysis_mode, event_time_source)
             VALUES ($1, 'analysis', 'unset') RETURNING id),
         added AS (
             INSERT INTO analysis.observables (root_id, type, value)
             SELECT (SELECT id FROM root), 'ipv4', gen_random_uuid()::text
             FROM generate_series(1, $2) RETURNING id)
         INSERT INTO queue.tasks (root_id, observable_id, module, state, attempts, error, updated_at)
         SELECT $1, id, $4, 'failed', 3, 'boom', now() - make_interval(mins => (id % 7)::int)
         FROM added ORDER BY id DESC LIMIT $3",
    )
    .bind(root)
    .bind(observables)
    .bind(failed)
    .bind(module)
    .execute(db.pool())
    .await
    .expect("adds the root");
    root
}

/// The rows the crash list's statement reads for a root's 20 failed tasks, the root newer than
/// the statistics and `more` observables larger. Counted on a connection of its own in a
/// transaction (`pg_stat_xact_user_tables`), sequential and index-only scans off, as ace-core's
/// `root_plans` tests count them.
async fn failed_tasks_reads(more: i64) -> i64 {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    // one finished root, then the statistics: even with root_id capped at one MCV (migration
    // 0116), a single analyzed root fills the whole MCV mass (mcv_sum = 1.0), so a root they
    // don't hold is estimated at one row
    root_with_failures(db, 30, 5, "crasher").await;
    sqlx::query("ANALYZE")
        .execute(db.pool())
        .await
        .expect("analyzes");
    let root = root_with_failures(db, 20 + more, 20, "crasher").await;
    let fresh = ace_core::Db::connect(test_db.config())
        .await
        .expect("connects");
    let mut tx = fresh.begin().await.expect("begins");
    for setting in [
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL enable_indexonlyscan = off",
    ] {
        sqlx::query(setting).execute(tx.conn()).await.expect("sets");
    }
    let page = ace_service::failed_tasks(tx.conn(), 51, Some(root), None, None)
        .await
        .expect("lists");
    assert_eq!(page.len(), 20);
    sqlx::query_scalar(
        "SELECT COALESCE(sum(COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)), 0)::bigint
         FROM pg_stat_xact_user_tables",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads the counts")
}

/// A page of a root's crashes reads its failed tasks and one observable each, however many
/// observables the root has. Before issue #30, filtered by a root newer than the statistics, it
/// could read each of the root's observables for each task.
#[tokio::test]
async fn a_roots_crashes_read_the_same_rows_however_many_observables_it_has() {
    const MORE: i64 = 1000;
    // the plans of a small root and a larger one may differ by a row or two
    const PLANS: i64 = 10;
    let small = failed_tasks_reads(0).await;
    let large = failed_tasks_reads(MORE).await;
    assert!(small > 0, "it read something: {small}");
    assert!(
        large <= small + PLANS,
        "rows read, on the root and with {MORE} more observables: {small}, {large}"
    );
}

/// The crash list's lookups give the rows its join gave, in its order, with and without each
/// filter and cursor, over roots with failed tasks of two modules.
#[tokio::test]
async fn the_crash_lists_lookups_answer_as_its_join_did() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let mut roots = Vec::new();
    for (n, module) in [(3, "crasher"), (8, "other"), (12, "crasher"), (1, "other")] {
        roots.push(root_with_failures(db, n + 4, n, module).await);
    }
    let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM queue.tasks ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    let mut conn = db.pool().acquire().await.expect("a connection");
    let mut compared = 0;
    for root in roots.iter().map(Some).chain([None]) {
        for module in [None, Some("crasher"), Some("other")] {
            for after in [None, Some(ids[2]), Some(ids[10])] {
                for limit in [1_i64, 5, 51] {
                    type Row = (
                        i64,
                        Uuid,
                        bool,
                        String,
                        i64,
                        String,
                        String,
                        i32,
                        i32,
                        String,
                        Vec<String>,
                        chrono::DateTime<chrono::Utc>,
                        chrono::DateTime<chrono::Utc>,
                    );
                    let before: Vec<Row> = sqlx::query_as(FAILED_TASKS_BEFORE)
                        .bind(limit)
                        .bind(root.copied())
                        .bind(module)
                        .bind(after)
                        .fetch_all(db.pool())
                        .await
                        .expect("reads");
                    let before: Vec<ace_service::Crash> = before
                        .into_iter()
                        .map(|r| ace_service::Crash {
                            id: r.0,
                            root: r.1,
                            alerted: r.2,
                            module: r.3,
                            observable_id: r.4,
                            observable_type: r.5,
                            observable_value: r.6,
                            attempts: r.7,
                            max_attempts: r.8,
                            error: r.9,
                            input_hashes: r.10,
                            created_at: r.11,
                            failed_at: r.12,
                        })
                        .collect();
                    let now =
                        ace_service::failed_tasks(&mut conn, limit, root.copied(), module, after)
                            .await
                            .expect("lists");
                    assert_eq!(
                        now, before,
                        "root {root:?}, module {module:?}, after {after:?}"
                    );
                    compared += now.len();
                }
            }
        }
    }
    assert!(compared > 100, "{compared} rows compared");
}

pub(crate) async fn disposition_records_its_row(db: &Db) -> String {
    let service = service(db);
    let root = alert(db).await;
    let alice = user(UserId(Uuid::from_u128(1)));
    may_disposition(db, &[Holder::User(UserId(Uuid::from_u128(1)))]).await;
    let scheduler = component("scheduler");
    may_disposition(
        db,
        &[Holder::Component(
            Component::new("scheduler").expect("valid"),
        )],
    )
    .await;

    service
        .disposition(&alice, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions");
    let first = last_audit(db).await;
    assert_eq!(first.actor, alice_json());
    assert_eq!(first.action, "disposition");
    assert_eq!(first.target, ("root".to_owned(), root.to_string()));
    assert_eq!(
        first.before,
        Some(json!({
            "disposition": null,
            "dispositioned_by": null,
            "analysis_mode": "correlation",
        }))
    );
    // an analyst's disposition takes an alert nobody owned (PLAN.md 7.17)
    assert_eq!(
        first.after,
        Some(json!({
            "disposition": "FALSE_POSITIVE",
            "dispositioned_by": alice_json(),
            "analysis_mode": row(db, root).await.mode,
            "owner": Uuid::from_u128(1),
        }))
    );
    let mut keys: Vec<&str> = first
        .details
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["event_time", "root_created_at", "title"]);

    // the row's time and the disposition's are one transaction's
    let (same,): (bool,) = sqlx::query_as(
        "SELECT a.created_at = r.dispositioned_at FROM service.audit a, analysis.roots r
         WHERE r.id = $1 AND a.target_id = $1::text",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("compares");
    assert!(same);

    // a later disposition says what it replaced, even when the disposition is the same
    service
        .disposition(&scheduler, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("dispositions again");
    let second = last_audit(db).await;
    assert_eq!(
        second.before.as_ref().expect("a before")["dispositioned_by"],
        alice_json()
    );
    assert_eq!(second.actor, json!({"kind": "internal", "id": "scheduler"}));
    second.action
}

pub(crate) async fn grant_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let holder = Holder::Component(Component::new("collector:journal").expect("valid"));
    assert!(
        service(db)
            .grant(&actor, &holder, &pattern("ALERT", "Read"), Effect::Deny)
            .await
            .expect("grants")
    );
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: json!({"kind": "user", "id": Uuid::from_u128(0xAD), "name": "alice"}),
            action: "grant".to_owned(),
            target: ("component".to_owned(), "collector:journal".to_owned()),
            before: None,
            after: Some(json!({"major": "alert", "minor": "read", "effect": "deny"})),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn revoke_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let target = UserId(Uuid::from_u128(0xB0B));
    grant(db, &Holder::User(target), "alert", "write", Effect::Allow).await;
    assert!(
        service(db)
            .revoke(
                &actor,
                &Holder::User(target),
                &pattern("alert", "write"),
                Effect::Allow
            )
            .await
            .expect("revokes")
    );
    let actor_json = json!({"kind": "user", "id": Uuid::from_u128(0xAD), "name": "alice"});
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: actor_json.clone(),
            action: "revoke".to_owned(),
            target: ("user".to_owned(), target.0.to_string()),
            before: Some(json!({
                "major": "alert",
                "minor": "write",
                "effect": "allow",
                "created_by": actor_json,
            })),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn trigger_scheduled_task_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let future = |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::ensure(db, "audit_trigger_task", "*/30 * * * *", &future)
        .await
        .expect("ensures");
    let before = ace_core::scheduler::due_at(db, "audit_trigger_task")
        .await
        .expect("due_at")
        .expect("row");
    let triggered = service(db)
        .trigger_scheduled_task(&actor, "audit_trigger_task")
        .await
        .expect("triggers");
    assert!(!triggered.already_due);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "trigger_scheduled_task".to_owned(),
            target: ("scheduled_task".to_owned(), "audit_trigger_task".to_owned()),
            before: Some(json!({"due_at": before})),
            after: Some(json!({"due_at": triggered.due_at})),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn invalidate_cache_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let mut tx = db.begin().await.expect("begin");
    let res = ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
        .with_summary("cached")
        .to_raw()
        .expect("raw");
    let id = ace_core::cache::keep(
        &mut tx,
        &ace_core::cache::Keep {
            key: [0x51; 32],
            module: "rdap_analyzer",
            observable_type: "fqdn",
            observable_value: "audit.example",
            result: &res,
            file_paths: Vec::new(),
            ttl: Duration::from_secs(3600),
        },
    )
    .await
    .expect("keep");
    tx.commit().await.expect("commit");

    let out = service(db)
        .invalidate_cache(&actor, &ace_service::CacheInvalidation::Entry { id })
        .await
        .expect("invalidates");
    assert_eq!(out.invalidated, 1);
    let row = last_audit(db).await;
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "invalidate_cache".to_owned(),
            target: ("analysis_cache".to_owned(), format!("entry/{id}")),
            before: Some(json!({
                "scope": "entry",
                "entry_id": id,
                "invalidated": 1
            })),
            after: None,
            details: json!({}),
        }
    );
    row.action
}

/// A write whose audit can't be stored fails and leaves no write. The constraint refuses every new row,
/// whichever way a future bug would: this is the failure, not a stand-in for it.
#[test]
fn every_write_fails_when_its_audit_fails() {
    on_a_large_stack(every_write_fails_when_its_audit_fails_in_turn);
}

async fn every_write_fails_when_its_audit_fails_in_turn() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (hunt_bucket, _hunt_cache) = bucket(db).await;
    let root = alert(db).await;
    let actor = admin(db).await;
    let held = Holder::User(UserId(Uuid::from_u128(2)));
    exists(db, &held).await;
    exists(db, &Holder::User(UserId(Uuid::from_u128(3)))).await;
    let every = pattern("*", "*");
    service
        .grant(&actor, &held, &every, Effect::Allow)
        .await
        .expect("grants");
    let bob = new_user(&service, &actor, "bob").await;
    let bob_actor = Actor::User {
        id: bob,
        name: "bob".to_owned(),
    };
    let bobs_session = service
        .login("bob", Password::new(PASSWORD), None)
        .await
        .expect("logs in");
    let key = service
        .create_api_key(&actor, "triage", None, &[])
        .await
        .expect("makes a key");
    for grant in [pattern("user", "self"), pattern("alert", "read")] {
        service
            .grant(&actor, &Holder::User(bob), &grant, Effect::Allow)
            .await
            .expect("grants");
    }
    let bobs_key = service
        .create_own_api_key(&bob_actor, "bob's", &[pattern("alert", "read")])
        .await
        .expect("makes bob's key");
    let team = service.create_group(&actor, "team").await.expect("a group");
    service
        .add_group_member(&actor, team, bob)
        .await
        .expect("adds bob");
    let other_team = service
        .create_group(&actor, "other team")
        .await
        .expect("a group");
    let (bucket, _cache) = bucket(db).await;
    let (file_root, file) = file_alert(db, &bucket).await;
    let crash = failed_task(db, file_root, file, "crasher", "the module panicked").await;
    let qa = qa_match(db, &bucket, file_root, file, QA_UUID, "v1").await;
    let expired_qa = qa_match(db, &bucket, file_root, file, "expired", "v1").await;
    expire_qa_match(db, expired_qa).await;
    let (submitted, files) = submission(&bucket, b"another file").await;
    let comment = service
        .add_observable_comment(&actor, "fqdn", "evil.example.com", "before")
        .await
        .expect("comments");
    service
        .set_preference(&bob_actor, &theme(Theme::Dark))
        .await
        .expect("sets bob's theme");
    let bobs_filter = service
        .create_saved_filter(
            &bob_actor,
            FilterScreen::Alerts,
            &new_filter("bob's", vec![text("Disposition", false, &["OPEN"])]),
        )
        .await
        .expect("saves bob's filter");
    let event = event_with(db, "audit fails", &[root]).await;
    let other_alert = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = ANY($1)")
        .bind(vec![root, other_alert])
        .execute(db.pool())
        .await
        .expect("makes them alerts");
    let unused_type = service
        .create_threat_type(&actor, "unused")
        .await
        .expect("adds a type");
    let malware = malware_named(db, "audit-fails").await;
    let threat = service
        .add_threat(&actor, malware, unused_type.id)
        .await
        .expect("adds a threat");
    let other_type = service
        .create_threat_type(&actor, "other")
        .await
        .expect("adds a type");
    let event_now = service
        .event(&actor, EventRef::Id(event))
        .await
        .expect("reads the event");
    let queued_command = service
        .start_command(&actor, "--help", None)
        .await
        .expect("starts a command")
        .run
        .id;
    let listed = service
        .add_list_entry(
            &actor,
            TEST_LIST.name,
            &list_entry(MatchKind::Substring, "before"),
        )
        .await
        .expect("adds an entry");
    let detected = service
        .create_detection(&actor, &new_detection("fqdn", "before.example"))
        .await
        .expect("adds a detection");
    let archive = email_archive(&bucket, db);
    archived(&archive, b"an archived email", "<audit-fails@example.com>").await;
    let acted = action_fixtures(db, &service, &actor).await;
    let (graded, graded_ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    service
        .set_detection_verdict(&actor, graded, graded_ids[0], Verdict::Fp)
        .await
        .expect("sets a verdict to clear");
    let verdicts_before = (
        stored_verdicts(db, graded).await,
        verdict_history(db, graded).await,
    );
    let lab = service
        .create_test_host(&actor, &HostFields::new("win10-01"))
        .await
        .expect("adds a test host");
    let associations = svs_attribution_tests::association::before_the_audit_breaks(db).await;
    let associations_before = svs_attribution_tests::association::rows(db, &associations).await;
    let reviews = svs_attribution_tests::association::review::before_the_audit_breaks(db).await;
    let reviews_before = svs_attribution_tests::association::review::rows(db, &reviews).await;
    let decisions = svs_results_tests::before_the_audit_breaks(db).await;
    let coverage = svs_results_tests::coverage::coverage_before_the_audit_breaks(db).await;
    let decisions_before = svs_results_tests::decision_rows(db).await;
    let coverage_before = svs_results_tests::coverage::coverage_rows(db).await;
    let runs = svs_runs_tests::before_the_audit_breaks(db).await;
    let automation = alert_automation_tests::before_the_audit_breaks(db).await;
    let automation_before = alert_automation_tests::rows(db, &automation).await;
    let runs_before = svs_runs_tests::runs_rows(db, &runs).await;
    let hosts_before = test_host_rows(db).await;
    // a sample for each of its actions
    let (_, relabelled, _) = audited_sample(db).await;
    let (_, reset, _) = audited_sample(db).await;
    service
        .relabel_svs_sample(&actor, &reset, RULE_UUID, Verdict::Fp)
        .await
        .expect("relabels to reset");
    let (_, confirmed, _) = audited_sample(db).await;
    let (_, retired, _) = audited_sample(db).await;
    let (_, unretired, _) = audited_sample(db).await;
    service
        .retire_svs_sample(&actor, &unretired, RULE_UUID, "to unretire")
        .await
        .expect("retires");
    let (_, deleted, _) = audited_sample(db).await;
    // a validation to request again, one to download from and one to prune (PLAN.md 7.10 batch 3)
    let svs_repo = svs_repository();
    let validations = validating(db, &svs_repo);
    let validation_content = format!("svs audit fails {}", Uuid::new_v4()).into_bytes();
    let validation_sample = sample_named(
        db,
        &bucket,
        "DELIVERY",
        &validation_content,
        &[RULE_UUID],
        "sample.bin",
    )
    .await;
    let downloadable = completed_validation(
        db,
        &svs_repo,
        &validation_head(),
        vec![result_row(
            ValidationCategory::Regression,
            &validation_sample,
        )],
    )
    .await;
    let prunable = completed_validation(db, &svs_repo, &"c".repeat(40), vec![]).await;
    sqlx::query(
        "UPDATE svs.validations SET finished_at = now() - interval '100 days' WHERE uuid = $1",
    )
    .bind(prunable)
    .execute(db.pool())
    .await
    .expect("ages it");
    let routable = routing_tests::routable(db).await;
    let routing_before = routing_tests::routing_rows(db, routable).await;
    let validations_before = validation_rows(db).await;
    let catalog = svs_catalog_tests::art(&["art_unittest"]).service(db);
    let catalog_before = svs_catalog_tests::catalog_rows(db).await;
    let samples_before = sample_rows(db).await;
    let actions_before = action_rows(db).await;
    let lists_before = list_rows(db).await;
    let commands_before = command_rows(db).await;
    let ai = ai_tests::before_the_audit_breaks(db).await;
    let alert_comment = alert_comment_tests::before_the_audit_breaks(&service, &actor, root).await;
    alert_comment_tests::seed_pin(db, alert_comment).await;
    let tuning = signature_tuning_tests::before_the_audit_breaks(&service, &actor, db).await;
    data_health_tests::a_report(&service).await;
    let tuning_before = signature_tuning_tests::queue_rows(db).await;
    let before = (
        row(db, root).await,
        tasks(db, root).await,
        permission_rows(db).await,
        audit_rows(db).await,
        credential_rows(db).await,
        root_count(db).await,
        group_rows(db).await,
        qa_state(db).await,
        comment_rows(db).await,
        preference_rows(db).await,
        saved_rows(db).await,
        event_rows(db).await,
    );

    let directed = other_alert;
    let directed_observable = observable_id(db, directed, "evil.example.com").await;
    let directed_before = directive_state(db, directed, directed_observable).await;

    let future_sched =
        |now: chrono::DateTime<chrono::Utc>| Some(now + chrono::TimeDelta::minutes(30));
    ace_core::scheduler::ensure(db, "rollback_sched_task", "*/30 * * * *", &future_sched)
        .await
        .expect("ensures scheduled task");
    let sched_due_before = ace_core::scheduler::due_at(db, "rollback_sched_task")
        .await
        .expect("due_at");

    let rollback_cache_id = {
        let mut tx = db.begin().await.expect("begin");
        let res =
            ace_results::ResultEnvelope::new(ace_results::types::rdap::RdapAnalysis::default())
                .with_summary("rollback")
                .to_raw()
                .expect("raw");
        let id = ace_core::cache::keep(
            &mut tx,
            &ace_core::cache::Keep {
                key: [0x52; 32],
                module: "rdap_analyzer",
                observable_type: "fqdn",
                observable_value: "rollback.example",
                result: &res,
                file_paths: Vec::new(),
                ttl: Duration::from_secs(3600),
            },
        )
        .await
        .expect("keep");
        tx.commit().await.expect("commit");
        id
    };

    sqlx::raw_sql("ALTER TABLE service.audit ADD CONSTRAINT broken CHECK (false) NOT VALID")
        .execute(db.pool())
        .await
        .expect("breaks the audit");

    let fresh = Holder::User(UserId(Uuid::from_u128(3)));
    let attempts = [
        (
            "disposition",
            // with a comment, which fails with it (PLAN.md 5.15)
            service
                .disposition(&actor, root, "IGNORE", None, Some("after"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "grant",
            service
                .grant(&actor, &fresh, &every, Effect::Allow)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "revoke",
            service
                .revoke(&actor, &held, &every, Effect::Allow)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_first_user",
            service
                .create_first_user(&username("first"), Password::new(PASSWORD), true)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_user",
            service
                .create_user(
                    &actor,
                    &username("carol"),
                    Password::new(PASSWORD),
                    &Profile::default(),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_user_enabled",
            service
                .set_user_enabled(&actor, bob, false)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "reset_password",
            service
                .reset_password(&actor, bob, Password::new(OTHER_PASSWORD))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "change_own_password",
            service
                .change_own_password(
                    &bob_actor,
                    Password::new(PASSWORD),
                    Password::new(OTHER_PASSWORD),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_api_key",
            service
                .create_api_key(&actor, "another", None, &[])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "revoke_api_key",
            service
                .revoke_api_key(&actor, key.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "login",
            service
                .login("bob", Password::new(PASSWORD), None)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "logout",
            service
                .logout(bobs_session.token.expose())
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "submit",
            service
                .submit(&actor, &bucket, &submitted, &files)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "submit_manual",
            service
                .submit_manual(&actor, &bucket, manual_tests::typed("audit fails"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_file",
            service
                .download_file(&actor, file_root, file)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_crash",
            service
                .download_crash(&actor, crash)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_qa_match",
            service
                .download_qa_match(&actor, qa)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_qa_matches",
            service
                .download_qa_matches(&actor, QA_UUID, None, &[])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "purge_qa_matches",
            service
                .purge_qa_matches(
                    &actor,
                    QA_UUID,
                    &QaPurge {
                        match_ids: Some(vec![qa]),
                        ..QaPurge::default()
                    },
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "prune_qa_matches",
            service
                .prune_qa_matches(&actor)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_observable_comment",
            service
                .add_observable_comment(&actor, "fqdn", "evil.example.com", "after")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_directives",
            service
                .add_directives(&actor, directed, directed_observable, &["crawl".to_owned()])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_observable",
            service
                .add_observable(
                    &actor,
                    directed,
                    &ace_service::AddObservable {
                        kind: "ipv4".to_owned(),
                        value: "198.51.100.7".to_owned(),
                        time: None,
                        directives: Vec::new(),
                    },
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "edit_observable_comment",
            service
                .edit_observable_comment(&actor, comment.id, "after")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_observable_comment",
            service
                .delete_observable_comment(&actor, comment.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "update_user",
            service
                .update_user(&actor, bob, &display_name("Bob"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "update_own_profile",
            service
                .update_own_profile(&bob_actor, &display_name("Bobby"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_group",
            service
                .create_group(&actor, "a third team")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_group",
            service
                .delete_group(&actor, team)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_group_member",
            service
                .add_group_member(&actor, other_team, bob)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "remove_group_member",
            service
                .remove_group_member(&actor, team, bob)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_api_key_scope",
            service
                .set_api_key_scope(&actor, key.id, "triage", &[pattern("alert", "read")])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_own_api_key",
            service
                .create_own_api_key(&bob_actor, "another", &[pattern("alert", "read")])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_own_api_key_scope",
            service
                .set_own_api_key_scope(
                    &bob_actor,
                    bobs_key.id,
                    "renamed",
                    &[pattern("alert", "read")],
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "revoke_own_api_key",
            service
                .revoke_own_api_key(&bob_actor, bobs_key.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_preference",
            service
                .set_preference(&bob_actor, &theme(Theme::Light))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "reset_preference",
            service
                .reset_preference(&bob_actor, PreferenceKey::Theme)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_saved_filter",
            service
                .create_saved_filter(
                    &bob_actor,
                    FilterScreen::Alerts,
                    &new_filter("another", vec![text("Disposition", false, &["OPEN"])]),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "update_saved_filter",
            service
                .update_saved_filter(
                    &bob_actor,
                    bobs_filter.id,
                    &ace_service::SavedFilterChange {
                        name: Some("renamed".to_owned()),
                        ..ace_service::SavedFilterChange::default()
                    },
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_saved_filter",
            service
                .delete_saved_filter(&bob_actor, bobs_filter.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_quick_filters",
            service
                .set_quick_filters(&bob_actor, FilterScreen::Alerts, &[bobs_filter.id])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        // the admin has no saved filter yet, so the seeding has two to add
        (
            "seed_saved_filters",
            service
                .seed_saved_filters(&actor, FilterScreen::Alerts)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_event_status",
            service
                .set_event_status(&actor, EventRef::Id(event), "CLOSED")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_threat_type",
            service
                .create_threat_type(&actor, "never made")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "rename_threat_type",
            service
                .rename_threat_type(&actor, other_type.id, "never renamed")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_threat_type",
            service
                .delete_threat_type(&actor, other_type.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_threat",
            service
                .add_threat(&actor, malware, other_type.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "remove_threat",
            service
                .remove_threat(&actor, threat.malware_id, threat.threat_type_id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_to_event",
            service
                .add_to_event(
                    &actor,
                    &EventChoice::New(NewEvent {
                        name: "never made".to_owned(),
                        ..NewEvent::default()
                    }),
                    &[root],
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_to_event",
            service
                .add_to_event(
                    &actor,
                    &EventChoice::Existing(EventRef::Id(event)),
                    &[other_alert],
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "edit_event",
            service
                .edit_event(
                    &actor,
                    EventRef::Id(event),
                    &EventEdit {
                        name: "never renamed".to_owned(),
                        campaign: CampaignChoice::New("never made".to_owned()),
                        malware: vec![MalwareChoice::New {
                            name: "never made".to_owned(),
                            threat_types: vec![other_type.id],
                        }],
                        ..edit_of(db, &event_now).await
                    },
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "remove_alerts",
            service
                .remove_alerts(&actor, EventRef::Id(event), &[root])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_event_tags",
            service
                .add_event_tags(&actor, EventRef::Id(event), &["never".to_owned()])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "start_command",
            service
                .start_command(&actor, "--version", Some(5))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "cancel_command",
            service
                .cancel_command(&actor, queued_command)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "add_list_entry",
            service
                .add_list_entry(
                    &actor,
                    TEST_LIST.name,
                    &list_entry(MatchKind::Exact, "after"),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "edit_list_entry",
            service
                .edit_list_entry(
                    &actor,
                    TEST_LIST.name,
                    listed.id,
                    &list_entry(MatchKind::Exact, "after"),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_list_entry",
            service
                .delete_list_entry(&actor, TEST_LIST.name, listed.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_detection",
            service
                .create_detection(&actor, &new_detection("fqdn", "after.example"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_detection",
            service
                .delete_detection(&actor, detected.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_detection_expiration",
            service
                .set_detection_expiration(&actor, detected.id, None)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "sync_hunts",
            service
                .sync_hunts(&hunter(), "splunk", &[loaded_hunt("a.yaml")])
                .await
                .expect_err("refused"),
        ),
        (
            "validate_hunt",
            service
                .validate_hunt(&actor, &|| (validation(), ()))
                .await
                .expect_err("refused"),
        ),
        (
            "archived_email",
            service
                .archived_email(&actor, &archive, "<audit-fails@example.com>")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "archived_email_by_hash",
            service
                .archived_email_by_hash(
                    &actor,
                    &archive,
                    &hex::encode(Sha256::digest(b"an archived email")),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "archived_email_download",
            service
                .archived_email_download(
                    &actor,
                    &archive,
                    &["<audit-fails@example.com>".to_owned()],
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "submit_collected",
            service
                .submit_collected(
                    &Actor::Internal {
                        id: Component::new("collector:audit").expect("valid"),
                    },
                    &hunt_bucket,
                    "audit",
                    Some("refused"),
                    ace_service::DEFAULT_KEY_LIFETIME,
                    &serde_json::from_value(json!({"description": "x"})).expect("a submission"),
                    &Origin::default(),
                    &[],
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "record_hunt_run",
            service
                .record_hunt_run(
                    &hunter(),
                    &hunt_bucket,
                    &hunt_run(HuntState::default(), vec![]),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "submit_hunt",
            service
                .submit_hunt(
                    &hunter(),
                    &hunt_bucket,
                    "splunk",
                    "hunt",
                    &hunt_submission(),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "queue_remediations",
            service
                .queue_remediations(&actor, RemediationAction::Remove, &[test_target("SUCCESS")])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "cancel_remediation",
            service
                .cancel_remediation(&actor, acted.pending)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "retry_remediation",
            service
                .retry_remediation(&actor, acted.removed)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "restore_remediation",
            service
                .restore_remediation(&actor, acted.removed)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_remediation",
            service
                .delete_remediation(&actor, acted.removed)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "request_file_collection",
            service
                .request_file_collection(&actor, &collection_ask("h9@C:\\z.exe", &[]))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_file_collection",
            service
                .download_file_collection(&actor, acted.collected)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "cancel_file_collection",
            service
                .cancel_file_collection(&actor, acted.collection)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "retry_file_collection",
            service
                .retry_file_collection(&actor, acted.collection)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_file_collection",
            service
                .delete_file_collection(&actor, acted.collection)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "prune_file_collections",
            service
                .prune_file_collections(&component("scheduler:file_collection_prune"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_detection_verdict",
            service
                .set_detection_verdict(&actor, graded, graded_ids[1], Verdict::Fp)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "clear_detection_verdict",
            service
                .clear_detection_verdict(&actor, graded, graded_ids[0])
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "set_detection_verdicts",
            service
                .set_detection_verdicts(
                    &actor,
                    &targets(graded, &graded_ids),
                    Some(Verdict::Tp),
                    &BatchRules::default(),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "confirm_detections",
            service
                .confirm_detections(&actor, graded)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "create_test_host",
            service
                .create_test_host(&actor, &HostFields::new("win10-02"))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "update_test_host",
            service
                .update_test_host(
                    &actor,
                    lab.id,
                    &HostFields::new("win10-03"),
                    ace_service::Precondition::None,
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_test_host",
            service
                .delete_test_host(&actor, lab.id)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "relabel_svs_sample",
            service
                .relabel_svs_sample(&actor, &relabelled, RULE_UUID, Verdict::Fp)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "reset_svs_sample_label",
            service
                .reset_svs_sample_label(&actor, &reset, RULE_UUID)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "confirm_svs_sample",
            service
                .confirm_svs_sample(&actor, &confirmed, RULE_UUID)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "retire_svs_sample",
            service
                .retire_svs_sample(&actor, &retired, RULE_UUID, "stale")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "unretire_svs_sample",
            service
                .unretire_svs_sample(&actor, &unretired, RULE_UUID)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "delete_svs_sample",
            service
                .delete_svs_sample(&actor, &bucket, &deleted, "privacy")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_svs_sample",
            service
                .download_svs_sample(&actor, &deleted, RULE_UUID)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_svs_samples",
            service
                .download_svs_samples(
                    &actor,
                    &SampleQuery {
                        filters: vec![FilterEntry::text("SHA256", false, &[&deleted])],
                        ..SampleQuery::default()
                    },
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
    ];
    let mut attempts = Vec::from(attempts);
    attempts.extend([
        (
            "request_svs_validation",
            validations
                .request_svs_validation(&actor, &ask(&validation_base(), &"d".repeat(40)))
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "download_svs_validation",
            validations
                .download_svs_validation(&actor, downloadable, &ResultSelection::default())
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "prune_svs_validations",
            validations
                .prune_svs_validations(&actor)
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
    ]);
    let refresher = svs_catalog_tests::refresher();
    attempts.extend([
        (
            "store_svs_catalog",
            catalog
                .store_svs_catalog(
                    &refresher,
                    "art_unittest",
                    &"c".repeat(40),
                    &svs_catalog_tests::one_parsed(svs_catalog_tests::GUID_A),
                )
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "record_svs_catalog_error",
            catalog
                .record_svs_catalog_error(&refresher, "art_unittest", "it failed")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
        (
            "retire_svs_catalog_repository",
            catalog
                .retire_svs_catalog_repository(&refresher, "gone")
                .await
                .map(|_| ())
                .expect_err("refused"),
        ),
    ]);
    // the first routing that moves an alert fails; one before it that moves nothing commits
    let routing_failed = loop {
        match service
            .route_due(&ace_service::routing::routing_actor())
            .await
        {
            Ok(Some(_)) => {}
            Ok(None) => panic!("nothing due moved an alert"),
            Err(error) => break error,
        }
    };
    attempts.push(("route_due", routing_failed));
    attempts.extend(svs_runs_tests::attempts_with_the_audit_broken(&runs, &actor).await);
    attempts.extend(svs_results_tests::attempts_with_the_audit_broken(&decisions, &actor).await);
    attempts.extend(
        svs_results_tests::coverage::coverage_attempts_with_the_audit_broken(&coverage, &actor)
            .await,
    );
    attempts.extend(
        svs_attribution_tests::association::attempts_with_the_audit_broken(&associations, &actor)
            .await,
    );
    attempts.extend(
        svs_attribution_tests::association::review::attempts_with_the_audit_broken(
            &reviews, &actor,
        )
        .await,
    );
    attempts.extend(ai_tests::attempts_with_the_audit_broken(&ai).await);
    attempts.extend(alert_automation_tests::attempts_with_the_audit_broken(&automation).await);
    attempts.extend(
        alert_comment_tests::attempts_with_the_audit_broken(&service, &actor, root, alert_comment)
            .await,
    );
    attempts.extend(
        signature_tuning_tests::attempts_with_the_audit_broken(&service, &actor, tuning).await,
    );
    attempts.extend(
        data_health_tests::attempts_with_the_audit_broken(&service, &actor, &hunt_bucket).await,
    );
    attempts.push((
        "trigger_scheduled_task",
        service
            .trigger_scheduled_task(&actor, "rollback_sched_task")
            .await
            .map(|_| ())
            .expect_err("refused"),
    ));
    attempts.push((
        "invalidate_cache",
        service
            .invalidate_cache(
                &actor,
                &ace_service::CacheInvalidation::Entry {
                    id: rollback_cache_id,
                },
            )
            .await
            .map(|_| ())
            .expect_err("refused"),
    ));
    let mut covered = BTreeSet::new();
    for (function, error) in &attempts {
        assert!(error.to_string().contains("broken"), "{function}: {error}");
        covered.insert((*function).to_owned());
    }
    assert_eq!(covered, write_functions(), "{WRITES_NEED_A_TEST}");
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM analysis.activity_pins WHERE comment_id=$1)"
        )
        .bind(alert_comment)
        .fetch_one(db.pool())
        .await
        .unwrap()
    );

    let after = (
        row(db, root).await,
        tasks(db, root).await,
        permission_rows(db).await,
        audit_rows(db).await,
        credential_rows(db).await,
        root_count(db).await,
        group_rows(db).await,
        qa_state(db).await,
        comment_rows(db).await,
        preference_rows(db).await,
        saved_rows(db).await,
        event_rows(db).await,
    );
    assert_eq!(after, before);
    assert_eq!(
        signature_tuning_tests::queue_rows(db).await,
        tuning_before,
        "no tuning item or request changed"
    );
    assert_eq!(
        (
            stored_verdicts(db, graded).await,
            verdict_history(db, graded).await,
        ),
        verdicts_before,
        "no verdict changed"
    );
    assert_eq!(action_rows(db).await, actions_before);
    assert_eq!(
        test_host_rows(db).await,
        hosts_before,
        "no test host changed"
    );
    assert_eq!(
        svs_runs_tests::runs_rows(db, &runs).await,
        runs_before,
        "no run or maintenance window changed, and no event or refusal was written"
    );
    assert_eq!(
        svs_results_tests::decision_rows(db).await,
        decisions_before,
        "no decision, ignore, setting, result or comment changed"
    );
    assert_eq!(
        svs_results_tests::coverage::coverage_rows(db).await,
        coverage_before,
        "no coverage row, snapshot or worklist row changed, and no error was recorded"
    );
    assert_eq!(
        svs_attribution_tests::association::rows(db, &associations).await,
        associations_before,
        "no alert's queue, disposition, owner or attributions changed"
    );
    assert_eq!(
        svs_attribution_tests::association::review::rows(db, &reviews).await,
        reviews_before,
        "no run's state, owner or reviewer changed, and no event was written"
    );
    assert_eq!(command_rows(db).await, commands_before);
    assert_eq!(
        alert_automation_tests::rows(db, &automation).await,
        automation_before,
        "no alert was dispositioned, no run recorded and no removal queued"
    );
    assert_eq!(sample_rows(db).await, samples_before, "no sample changed");
    assert_eq!(
        validation_rows(db).await,
        validations_before,
        "no validation changed"
    );
    assert_eq!(
        svs_catalog_tests::catalog_rows(db).await,
        catalog_before,
        "no catalog row changed"
    );
    assert_eq!(
        routing_tests::routing_rows(db, routable).await,
        routing_before,
        "no alert moved, and its routing is still due"
    );
    assert_eq!(
        list_rows(db).await,
        lists_before,
        "no list changed, nor its version"
    );
    assert_eq!(
        queue::completions(db, root).await.expect("reads"),
        [],
        "nothing ended the pass"
    );
    assert_eq!(
        directive_state(db, directed, directed_observable).await,
        directed_before,
        "no directive was added, and the alert's mode and tasks are as they were"
    );
    assert_eq!(
        ace_core::scheduler::due_at(db, "rollback_sched_task")
            .await
            .expect("due_at"),
        sched_due_before,
        "scheduled task due_at rolled back when audit failed"
    );
    {
        let mut tx = db.begin().await.expect("begin");
        assert!(
            ace_core::cache::find(&mut tx, &[0x52; 32])
                .await
                .expect("find")
                .is_some(),
            "cache invalidation rolled back when audit failed"
        );
    }
}

/// As in ace3, a refusal is a log line and not a record, a failed write rolled its row back, and a
/// write that found nothing to do isn't an event.
#[tokio::test]
async fn only_a_change_that_committed_has_a_row() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let root = alert(db).await;
    let outsider = user(UserId(Uuid::from_u128(4)));
    let actor = admin(db).await;
    let holder = Holder::User(UserId(Uuid::from_u128(5)));
    exists(db, &holder).await;
    let every = pattern("*", "*");

    service
        .disposition(&outsider, root, "IGNORE", None, None)
        .await
        .expect_err("refused");
    service
        .grant(&outsider, &holder, &every, Effect::Allow)
        .await
        .expect_err("refused");
    service
        .revoke(&outsider, &holder, &every, Effect::Allow)
        .await
        .expect_err("refused");
    service
        .disposition(&actor, Uuid::from_u128(9), "IGNORE", None, None)
        .await
        .expect_err("no such root");
    assert!(
        !service
            .revoke(&actor, &holder, &every, Effect::Allow)
            .await
            .expect("finds nothing")
    );
    assert_eq!(audit_rows(db).await, []);

    assert!(
        service
            .grant(&actor, &holder, &every, Effect::Allow)
            .await
            .expect("grants")
    );
    assert!(
        !service
            .grant(&actor, &holder, &every, Effect::Allow)
            .await
            .expect("finds it there")
    );
    assert_eq!(audit_rows(db).await.len(), 1);
}

/// Each row's `before` is the state the last one left, since the write locks the root first.
#[tokio::test]
async fn concurrent_dispositions_each_record_what_they_replaced() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let root = alert(db).await;
    let actor = admin(db).await;
    let writes = [
        "IGNORE",
        "FALSE_POSITIVE",
        "UNKNOWN",
        "REVIEWED",
        "GRAYWARE",
        "DELIVERY",
    ]
    .map(|disposition| {
        let (service, actor) = (service.clone(), actor.clone());
        tokio::spawn(async move {
            service
                .disposition(&actor, root, disposition, None, None)
                .await
                .expect("dispositions");
        })
    });
    for write in writes {
        write.await.expect("runs");
    }
    let rows = audit_rows(db).await;
    assert_eq!(rows.len(), 6);
    let mut last = Value::Null;
    for row in rows {
        assert_eq!(row.before.expect("a before")["disposition"], last);
        last = row.after.expect("an after")["disposition"].clone();
    }
    assert_eq!(
        row(db, root).await.disposition,
        last.as_str().map(str::to_owned)
    );
}

/// A row can't change or go, whichever statement tries, and it still needs a whole actor.
#[tokio::test]
async fn the_audit_table_is_append_only() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    exists(db, &Holder::User(UserId(Uuid::from_u128(5)))).await;
    service(db)
        .grant(
            &actor,
            &Holder::User(UserId(Uuid::from_u128(5))),
            &pattern("*", "*"),
            Effect::Allow,
        )
        .await
        .expect("grants");
    let before = audit_rows(db).await;

    for statement in [
        "UPDATE service.audit SET action = 'forged'",
        "UPDATE service.audit SET action = 'forged' WHERE false",
        "DELETE FROM service.audit",
        "TRUNCATE service.audit",
    ] {
        let error = sqlx::raw_sql(statement)
            .execute(db.pool())
            .await
            .expect_err(statement);
        assert!(error.to_string().contains("append-only"), "{error}");
    }
    assert_eq!(audit_rows(db).await, before);

    for statement in [
        "INSERT INTO service.audit (actor, action, target_kind, target_id, after)
         VALUES (NULL, 'grant', 'user', 'x', '{}')",
        "INSERT INTO service.audit (actor, action, target_kind, target_id, after)
         VALUES ('{}', 'grant', 'user', 'x', '{}')",
        r#"INSERT INTO service.audit (actor, action, target_kind, target_id, after)
           VALUES ('{"kind": "wizard", "id": "x"}', 'grant', 'user', 'x', '{}')"#,
        r#"INSERT INTO service.audit (actor, action, target_kind, target_id, after)
           VALUES ('{"kind": "user", "id": ""}', 'grant', 'user', 'x', '{}')"#,
    ] {
        let error = sqlx::raw_sql(statement)
            .execute(db.pool())
            .await
            .expect_err(statement);
        assert!(error.as_database_error().is_some(), "{error}");
    }
}

/// Deleting what a row describes leaves the row, and the row can still say what it was.
#[tokio::test]
async fn a_row_outlives_what_it_describes() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let mut new_root = NewRoot::new("correlation");
    new_root.description = "Quarterly invoice".to_owned();
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &new_root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");
    service
        .disposition(&actor, new_root.id, "IGNORE", None, None)
        .await
        .expect("dispositions");
    let group = group_of(db, Uuid::from_u128(7), UserId(Uuid::from_u128(8))).await;
    service
        .grant(&actor, &group, &pattern("alert", "read"), Effect::Allow)
        .await
        .expect("grants");
    let before = audit_rows(db).await;
    assert_eq!(before.len(), 2);

    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(new_root.id)
        .execute(db.pool())
        .await
        .expect("deletes the alert");
    sqlx::query("DELETE FROM service.groups WHERE id = $1")
        .bind(Uuid::from_u128(7))
        .execute(db.pool())
        .await
        .expect("deletes the group and its grants");

    let after = audit_rows(db).await;
    assert_eq!(after, before);
    assert_eq!(after[0].details["title"], "Quarterly invoice");
}

/// What an alert's sender wrote is kept as they wrote it, up to the cap, and comes back as data. A row
/// that names an API key holds its id and name and nothing else about it.
#[tokio::test]
async fn untrusted_text_is_data_and_no_credential_reaches_a_row() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let id = ApiKeyId(Uuid::from_u128(6));
    let owner = UserId(Uuid::from_u128(1));
    let actor = key(id, Some(owner));
    may_disposition(db, &[Holder::ApiKey(id), Holder::User(owner)]).await;
    let hostile = r#"'); DROP TABLE service.audit; -- <script>alert("x")</script> é"#;
    let mut new_root = NewRoot::new("correlation");
    new_root.description = hostile.repeat(100);
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &new_root)
        .await
        .expect("creates");
    tx.commit().await.expect("commits");

    service(db)
        .disposition(&actor, new_root.id, "IGNORE", None, None)
        .await
        .expect("dispositions");

    let row = last_audit(db).await;
    let capped: String = new_root.description.chars().take(1024).collect();
    assert_eq!(row.details["title"], capped);
    assert_eq!(
        row.actor,
        json!({"kind": "api_key", "id": id.0, "name": "triage", "owner": owner.0}),
        "the whole actor, so a new field holding a key would fail here"
    );
}

/// ace3 #830's complaint: an operator couldn't search one field for what a user or key did. Here a
/// user's own writes and their keys' come back from one identity, and a component is found the same way.
#[tokio::test]
async fn one_query_finds_what_an_identity_did() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let alice = UserId(Uuid::from_u128(1));
    let alices_key = ApiKeyId(Uuid::from_u128(2));
    let others_key = ApiKeyId(Uuid::from_u128(3));
    let scheduler = Component::new("scheduler").expect("valid");
    may_disposition(
        db,
        &[
            Holder::User(alice),
            Holder::ApiKey(alices_key),
            Holder::ApiKey(others_key),
            Holder::Component(scheduler.clone()),
        ],
    )
    .await;
    let setup = audit_rows(db).await.len();
    for actor in [
        user(alice),
        key(alices_key, Some(alice)),
        key(others_key, None),
        component("scheduler"),
    ] {
        let root = alert(db).await;
        service
            .disposition(&actor, root, "IGNORE", None, None)
            .await
            .expect("dispositions");
    }
    assert_eq!(audit_rows(db).await.len(), setup + 4);

    let did = |identity: String| async move {
        let found: Vec<(String,)> = sqlx::query_as(
            "SELECT actor ->> 'kind' FROM service.audit
             WHERE action = 'disposition' AND (actor ->> 'id' = $1 OR actor ->> 'owner' = $1)
             ORDER BY id",
        )
        .bind(identity)
        .fetch_all(db.pool())
        .await
        .expect("reads");
        found.into_iter().map(|(kind,)| kind).collect::<Vec<_>>()
    };
    assert_eq!(did(alice.0.to_string()).await, ["user", "api_key"]);
    assert_eq!(did(others_key.0.to_string()).await, ["api_key"]);
    assert_eq!(did("scheduler".to_owned()).await, ["internal"]);
}
