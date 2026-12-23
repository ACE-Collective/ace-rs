//! Data health's storage (ace-data-health): what the `data-health` process remembers between runs
//! ([`DataHealthStore`]), and the reads and writes its pages and APIs make, each with its
//! permission: reads need `signature:read`, sending a hunt to the tuning queue `alert:write`.

mod reads;
mod requests;
mod store;
mod telemetry;

pub use reads::{TUNING_MONITOR, TuningKind, VerificationKind};
pub use requests::{
    FieldHistoryQuery, FieldSearchQuery, TelemetrySourceQuery, TelemetrySourcesQuery,
    tuning_target, verification_target,
};
pub use store::{DataHealthStore, JobRow, Verification};
pub use telemetry::{TelemetryFilter, TelemetryKind};
