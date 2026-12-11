//! Lease API integration tests, split by concern under `tests/lease_api/`.

mod actions;
mod common;
mod email_archive;
mod email_threads;
mod file_asks_and_kept;
mod reads;
mod remediation_checks;
mod scans;
mod svs_and_leasing;

pub(crate) use common::{
    OTHER_TOKEN, assert_refusals, lease_one, root_of, status, until_sessions_wait,
};
