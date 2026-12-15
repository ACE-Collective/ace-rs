//! The crate's integration tests as one test program. Cargo would build each file here as a test
//! program of its own, each linking every dependency again, and those programs were most of the
//! coverage build's size. `Cargo.toml` turns that off (`autotests = false`) and builds this file
//! alone, so a test file runs only once it's declared below, which `every_test_file_is_declared`
//! checks.

mod bucket;
mod cache;
mod cancellation;
mod cleanup;
mod common;
mod completion;
mod db;
mod delays;
mod eligibility;
mod end_rows;
mod end_statements;
mod enqueue_batch;
mod leases;
mod listeners;
mod nrd;
mod queue;
mod rate_limits;
mod remediation_coverage;
mod root_cache;
mod root_plans;
mod rulesets;
mod scans;
mod scheduler;
mod sqs;
mod submissions;
mod task_tokens;
mod test_db;
mod transactions;
mod tree;
mod wakeups;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
