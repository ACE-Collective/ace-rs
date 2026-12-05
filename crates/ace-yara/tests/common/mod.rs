//! Helpers shared by the integration tests.

#![allow(dead_code)]

use std::path::PathBuf;

pub fn fixture(path: &str) -> PathBuf {
    ace_testkit::manifest_dir()
        .join("tests/fixtures")
        .join(path)
}
