//! The crate's integration tests as one test program. Cargo would build each file here as a test
//! program of its own, each linking every dependency again, and those programs were most of the
//! coverage build's size. `Cargo.toml` turns that off (`autotests = false`) and builds this file
//! alone, so a test file runs only once it's declared below, which `every_test_file_is_declared`
//! checks.

mod common;
mod filter;
mod load;
mod mime;
mod regex;
mod replay;
mod ruleset;
mod scan;

#[test]
fn every_test_file_is_declared() {
    ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir());
}
