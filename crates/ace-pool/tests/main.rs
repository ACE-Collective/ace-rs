//! The crate's integration tests as one test program. Cargo would build each file here as a test
//! program of its own, each linking every dependency again, and those programs were most of the
//! coverage build's size. `Cargo.toml` turns that off (`autotests = false`) and builds this file
//! alone, so a test file runs only once it's declared below, which `every_test_file_is_declared`
//! checks.

mod async_pool;
mod aws_scanners;
mod common;
mod containment;
mod hung_tasks;
mod lambda_containment;
mod lambda_handlers;
mod lease_api;
mod overlay;
mod rate_limits;
mod replay;
mod result_writes;
mod root_cache;
mod secrets;
mod shutdown;
mod supervisor;
mod telemetry;
mod yara_pool;
mod yara_qa;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
