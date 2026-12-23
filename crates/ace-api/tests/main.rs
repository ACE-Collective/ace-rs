//! The `ace-api` integration tests as one test program (`--test api`).
//!
//! `Cargo.toml` sets `autotests = false` and points the `api` test target at this file so
//! adding an area test file links one binary instead of one per file, and concurrent PRs
//! touching different areas do not collide on one monolithic file. Every `tests/<name>.rs` file
//! runs only once declared below, which `every_test_file_is_declared` checks.

mod ai;
mod alerts;
mod archives_and_qa;
mod common;
mod data_health;
mod filters_and_events;
mod hunts_and_remediations;
mod lists_and_ops;
mod openapi;
mod signature_tuning;
mod svs_review_and_search;
mod svs_runs;
mod svs_samples;
mod users_and_auth;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
