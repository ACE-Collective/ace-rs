//! The `ace-gui` integration tests as one test program (`--test gui`).
//!
//! `Cargo.toml` sets `autotests = false` and points the `gui` test target at this file so
//! adding an area test file links one binary instead of one per file, and concurrent PRs
//! touching different areas do not collide on one monolithic file. Every `tests/<name>.rs` file
//! runs only once declared below, which `every_test_file_is_declared` checks.

mod add_observable;
mod admin;
mod alert_list;
mod alert_logging;
mod alert_view;
mod analysis_views;
mod analyze_pages;
mod auth;
mod common;
mod data_health;
mod events;
mod help;
mod preferences;
mod remediations;
mod search_pages;
mod signatures;
mod svs;
mod work_panel;
mod workspace_metrics;
mod workspaces;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
