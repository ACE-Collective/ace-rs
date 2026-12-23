//! The `ace-service` integration tests as one test program (`--test service`).
//!
//! `Cargo.toml` sets `autotests = false` and points the `service` test target at this file so
//! adding an area test file links one binary instead of one per file, and concurrent PRs
//! touching different areas do not collide on one monolithic file. Every `tests/<name>.rs` file
//! (or `tests/<name>/mod.rs` directory) runs only once declared below, which
//! `every_test_file_is_declared` checks.

mod activity;
mod activity_history;
mod add_observable_tests;
mod ai_tests;
mod alert_automation_tests;
mod alert_comment_tests;
mod alert_observable_tests;
mod alert_result_tests;
mod audit;
mod auth_and_users;
mod commands_and_graph;
mod common;
mod commonalities_tests;
mod data_health_tests;
mod directive_tests;
mod events;
mod grants_and_dispositions;
mod listeners;
mod lists_and_hunts;
mod manual_tests;
mod monitoring_and_cache;
mod observable_comments;
mod observable_pattern_tests;
mod ownership_tests;
mod preferences_and_filters;
mod remediation_filter_tests;
mod remediations;
mod require_tests;
mod routing_tests;
mod search_tests;
mod signature_tuning_tests;
mod svs_attribution_tests;
mod svs_catalog_tests;
mod svs_hosts;
mod svs_results_tests;
mod svs_runs_tests;
mod svs_samples;
mod svs_validations;
mod verdicts;
mod work_tests;
mod workspace_analytics;
mod yara_qa;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
