//! The `ace-site-example` integration tests as one test program (`--test site`).
//!
//! `Cargo.toml` sets `autotests = false` and points the `site` test target at this file so
//! adding an area test file links one binary instead of one per file. Every `tests/<name>.rs`
//! file runs only once declared below, which `every_test_file_is_declared` checks.

mod around_the_alert;
mod binary_and_views;
mod common;
mod hunts_and_queries;
mod routing_and_pools;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
