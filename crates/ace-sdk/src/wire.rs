//! What the core and a pool send each other over the lease API (PLAN.md 2.14).
//!
//! A worker leases a task, renews its lease while the module runs, and ends it with a
//! `TaskEnd`. A file's bytes never pass through the API: a leased task carries a presigned URL
//! to download its input from the bucket, and the worker asks for a presigned URL to upload each
//! file the module wrote. So a worker holds an API token and nothing else.

use std::collections::BTreeMap;
use std::path::Path;

use ace_results::types::file_type::TypeFacts;
use ace_results::{
    AlertPath, FileRole, ObservableKind, ObservableRef, Relationship, ResultEnvelope, Sha256,
    YaraMeta,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::context::{DelayedRun, InputFile, Observable};
use crate::lists::WireList;
use crate::writes::WireWrite;

/// The paths of the lease API, under its base URL.
pub mod paths {
    pub const LEASE: &str = "/api/worker/v1/lease";

    /// The ruleset a YARA pool should scan with (PLAN.md 2.26).
    pub const RULESET: &str = "/api/worker/v1/yara/ruleset";

    /// `/api/worker/v1/tasks/<id>/<action>`, where action is `renew`, `end`, `release` or
    /// `uploads`.
    pub fn task(id: i64, action: &str) -> String {
        format!("/api/worker/v1/tasks/{id}/{action}")
    }

    /// A read of ACE's own data for a leased task (PLAN.md 7.2, `crate::reads`).
    pub fn read(id: i64, read: &str) -> String {
        format!("/api/worker/v1/tasks/{id}/reads/{read}")
    }

    /// The same read for a task being replayed, with the admin token and no lease.
    pub fn replay_read(id: i64, read: &str) -> String {
        format!("/api/admin/v1/tasks/{id}/reads/{read}")
    }

    /// The replay view of a task, for `ace task replay` (PLAN.md 2.20).
    pub fn replay(id: i64) -> String {
        format!("/api/admin/v1/tasks/{id}/replay")
    }

    /// A GUI command for a pool that runs them (PLAN.md 5.12).
    pub const COMMAND_LEASE: &str = "/api/worker/v1/commands/lease";

    /// `/api/worker/v1/commands/<id>/<action>`, where action is `report` or `end`.
    pub fn command(id: i64, action: &str) -> String {
        format!("/api/worker/v1/commands/{id}/{action}")
    }
}

/// What a pool lists among its modules in `ACE_RS_POOLS` to run GUI commands (PLAN.md 5.12). No module
/// can have the name, and it's the payload that wakes the pools waiting for a command.
pub const COMMANDS: &str = "@commands";

/// A worker asking for tasks. The answer is a list of `LeasedTask`, never empty, or 204 when the
/// wait ended with none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRequest {
    /// The worker's name, unique within its pool, such as `<host>/<pid>/<slot>`.
    pub worker: String,
    /// Only these of the pool's modules; empty means all of them.
    #[serde(default)]
    pub modules: Vec<String>,
    /// How long the core may hold the request open waiting for a task, up to its own limit.
    #[serde(default)]
    pub wait_seconds: u64,
    /// The most tasks the answer may hold: how many the worker can start now, which for a pool is
    /// its free slots. The core answers as soon as it has one, with as many as are due up to
    /// this, and it never waits to fill the list. Left out or 0 asks for one. The core has a
    /// limit of its own (`MAX_LEASED_AT_ONCE`).
    #[serde(default)]
    pub max: u32,
}

/// The most tasks one lease request is answered with, whatever it asks for. A pool with more free
/// slots than this asks again for the rest.
pub const MAX_LEASED_AT_ONCE: u32 = 64;

/// A URL the bucket accepts without credentials until it expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presigned {
    pub url: String,
    /// Headers the request must send as they are, because the signature covers them.
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// A file observable's record, and where to download it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskFile {
    pub path: AlertPath,
    pub sha256: Sha256,
    pub size: u64,
    /// The file's type: what the type step found in its bytes (PLAN.md decision 25). None while
    /// the type step hasn't run, which only its own task sees, or when it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<TypeFacts>,
    /// What its producer made it, under its analysis path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<FileRole>,
    #[serde(default)]
    pub yara_meta: Vec<YaraMeta>,
    /// Where to download its bytes: for a parser, and for a lookup that reads them
    /// (`Module::READS_INPUT_FILE`, PLAN.md decision 45). None for any other lookup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<Presigned>,
}

/// The observable a leased task analyzes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskObservable {
    #[serde(rename = "type")]
    pub kind: ObservableKind,
    pub value: String,
    #[serde(default)]
    pub time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub directives: Vec<String>,
    /// Set when the observable is a file.
    #[serde(default)]
    pub file: Option<TaskFile>,
    /// The observable this one stands in for, such as the document a part came out of.
    #[serde(default)]
    pub redirection: Option<ObservableRef>,
    /// Its relationships to other observables, such as the host a command line ran on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<Relationship>,
}

impl TaskObservable {
    /// The observable as a module sees it, with a file's bytes at `local_path`.
    pub fn to_observable(&self, local_path: Option<&Path>) -> Observable {
        let file = match (&self.file, local_path) {
            (Some(file), Some(local_path)) => Some(InputFile {
                path: file.path.clone(),
                sha256: file.sha256,
                size: file.size,
                yara_meta: file.yara_meta.clone(),
                mime_type: file.facts.as_ref().map(|facts| facts.mime.clone()),
                facts: file.facts.clone(),
                role: file.role,
                local_path: local_path.to_owned(),
            }),
            _ => None,
        };
        Observable {
            kind: self.kind,
            value: self.value.clone(),
            time: self.time,
            path: self.file.as_ref().map(|f| f.path.clone()),
            file,
            directives: self.directives.clone(),
            redirection: self.redirection.clone(),
            relationships: self.relationships.clone(),
        }
    }
}

/// A task a worker holds the lease on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasedTask {
    pub id: i64,
    pub root: Uuid,
    pub module: String,
    /// This lease included.
    pub attempts: i32,
    pub lease_expires_at: DateTime<Utc>,
    /// How long each renewal extends the lease.
    pub lease_seconds: f64,
    pub observable: TaskObservable,
    /// Set when the module asked for a delay on an earlier run.
    #[serde(default)]
    pub delayed: Option<DelayedRun>,
    #[serde(default)]
    pub input_hashes: Vec<String>,
    /// The email that carried the task's observable, for a module that reads it
    /// (`Module::READS_CARRYING_EMAIL`). None when the module doesn't, or no email carried it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrying_email: Option<CarryingEmail>,
    /// For a module that reads its carrying email: an email in the root hasn't been parsed yet, so
    /// `carrying_email` can't be told yet. A module that needs it delays itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub emails_pending: bool,
    /// The YARA rules that matched the task's observable or anything below it, by name, for a module
    /// that runs last (`Module::RUNS_LAST`). Empty for any other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yara_rules_below: Vec<String>,
    /// The analyst-edited lists the module reads (`Module::LISTS`), as they were when the core handed
    /// the task out (PLAN.md 5.14). Empty for a module that reads none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<WireList>,
    /// The observable's results from the modules the task's module depends on
    /// (`Module::DEPENDS_ON`): each one's details, by module.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_results: BTreeMap<String, Value>,
    /// Of those results, the ones whose module said it failed (`ResultEnvelope::error`): each
    /// one's reason, by module. A module that trusts a dependency's details checks this first, as
    /// ace3's check `analysis.error`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_errors: BTreeMap<String, String>,
    /// For a module that runs last, the observables below the task's of the types it reads there
    /// (`Module::READS_BELOW`), in the order they were added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observables_below: Vec<ObservableRef>,
    /// For a module that reads them (`Module::READS_ADDED_BY`), the modules whose results added the
    /// task's observable, by name, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_by: Vec<String>,
    /// For a module that reads them (`Module::READS_RELATED_TAGS`), the tags of each observable the
    /// task's observable has a relationship to, in the order of its relationships.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_tags: Vec<RelatedTags>,
    /// For a module that reads it (`Module::READS_TREE`), the root's tree when the task was leased.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<crate::tree::TreeView>,
    /// For a module that asked for a scan in its last delay, the scan (PLAN.md 7.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<crate::scanners::WireScan>,
    /// The facts the module's declaration reads (`Module::takes`) that its `analyze` may not see:
    /// the pool checks the declaration on them, and `TaskContext` keeps them from `analyze`
    /// (`crate::takes`, *Reads that only decide*). Empty for a module whose declaration reads none.
    #[serde(default, skip_serializing_if = "Gate::is_empty")]
    pub gate: Gate,
    /// For a module that reads which modules added its observable (`Module::READS_ADDED_BY`):
    /// whether the observable came with its root's submission, as ace3's root analysis holds it
    /// among its own observables. False for any other.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub at_root: bool,
    /// For a module that reads it (`Module::READS_EVENT_TIME`), the root's event time, ace3's
    /// `get_root().event_time`, with where it came from. None for any other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time: Option<RootEventTime>,
    /// Short-lived token scoped strictly to reporting this task id (`renew`, `uploads`, `end`,
    /// `release`), so a Lambda parser function never holds a pool-wide bearer token (PLAN.md 8.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_token: Option<String>,
}

/// What a declaration reads that `analyze` may not see (`LeasedTask::gate`): each part is sent only
/// when the module's declaration reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    /// The root's analysis mode (`takes::Condition::Mode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The modules whose results added the observable, in order (`takes::Condition::AddedBy`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_by: Vec<String>,
    /// The observable came with its root's submission (`takes::Condition::AtRoot`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub at_root: bool,
    /// Where each of the observable's directives came from (`takes::Condition::DirectiveFrom`,
    /// PLAN.md decision 44), in directive and source order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directive_sources: Vec<crate::directives::SourcedDirective>,
}

impl Gate {
    pub fn is_empty(&self) -> bool {
        self.mode.is_none()
            && self.added_by.is_empty()
            && !self.at_root
            && self.directive_sources.is_empty()
    }
}

/// A root's event time and where it came from (ace3 #850): `time` is what ace3's
/// `RootAnalysis.event_time` holds, which is the time ACE gave the root when its submitter gave none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootEventTime {
    pub time: Option<DateTime<Utc>>,
    pub source: EventTimeSource,
}

/// Where a root's event time came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventTimeSource {
    /// The event itself, as its submitter knew it.
    Event,
    /// A hunt's query time, for a result with no time of its own.
    QueryTime,
    /// The time ACE substituted because the submitter gave none.
    Now,
    /// No time.
    Unset,
}

/// An observable the task's observable is related to, and its tags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelatedTags {
    pub observable: ObservableRef,
    pub tags: Vec<String>,
}

/// What a module may read of the email that carried its observable (PLAN.md 4.6). A worker holds no
/// database credentials, so the core looks it up when it hands out the task. PLAN.md 7.2's read
/// endpoints are the general form of this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarryingEmail {
    /// The email's text and HTML body parts, in the order its module extracted them; none for a
    /// message with no text part.
    pub parts: Vec<EmailBodyPart>,
}

/// Where to download one body part of a carrying email, and what kind it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailBodyPart {
    /// An HTML part rather than plain text.
    pub html: bool,
    pub download: Presigned,
}

/// The ruleset a YARA pool should scan with: the latest the core built (PLAN.md 2.26), and
/// where to download its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentRuleset {
    /// The sha256 of the serialized ruleset.
    pub key: Sha256,
    /// The commit of the signatures repository it was built from.
    pub commit: String,
    pub download: Presigned,
}

/// A renewed lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Renewal {
    pub expires_at: DateTime<Utc>,
    /// The task's root was cancelled: stop the module.
    pub cancel_requested: bool,
}

/// How a task ended, as the worker reports it.
// One is made per task and sent once, so the size of the result variant costs nothing worth a
// Box, as with `Outcome`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum TaskEnd {
    /// The module's result. Its files must have been uploaded first. The writes to ACE's data the
    /// task made (`Module::WRITES`) land in the result's transaction.
    Done {
        result: ResultEnvelope<Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writes: Vec<WireWrite>,
        /// For a module whose results the core keeps (`Module::CACHE`): the versions of its tools,
        /// files and libraries in the pool that ran it, by `tool:<name>`, `file:<path>` and
        /// `library:<name>`, which the pool read when it started. They are in the key its result is
        /// kept under (`crate::cache`), so a result is kept under what made it. Empty for any other.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        probes: BTreeMap<String, String>,
        /// False when the module asked that the analysis cache not keep the result
        /// (`Outcome::DoneNotKept`, PLAN.md decision 47). True, the default, keeps it where its
        /// module's results are kept.
        #[serde(default = "keep_by_default", skip_serializing_if = "is_kept")]
        keep: bool,
        /// The longest the analysis cache may keep it, in seconds, when the module said
        /// (`Outcome::DoneKeptFor`): the core keeps it for the shorter of this and the module's time
        /// to live. Left out for the module's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_for_seconds: Option<u64>,
    },
    /// The module's result as far as it goes (`Outcome::Incomplete`, PLAN.md decision 34), landed
    /// as a `Done` is, writes and all, and the task runs again when its observable changes.
    Incomplete {
        result: ResultEnvelope<Value>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writes: Vec<WireWrite>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        probes: BTreeMap<String, String>,
    },
    /// The module had nothing to store about the observable, and its writes, if it made any, land
    /// as the task ends.
    Skipped {
        reason: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writes: Vec<WireWrite>,
    },
    /// Run the task again after `after_seconds`, with `state` for the next run, and the scan to run
    /// meanwhile, if the module asked for one (PLAN.md 7.7): its inputs the module wrote must have
    /// been uploaded first, as a result's files are. The writes that land with a delay
    /// (`crate::writes::lands_on_delay`) land in the delay's transaction; no other may be here.
    Delay {
        after_seconds: f64,
        #[serde(default)]
        state: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scan: Option<crate::scanners::ScanRequest>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writes: Vec<WireWrite>,
    },
    /// The module or its setup failed.
    Failed { error: String },
    /// A peer the module depends on couldn't be reached (`ModuleError::Unavailable`): the core runs
    /// the task again later while it has attempts left, and fails it after its last.
    Unavailable { error: String },
    /// The module stopped because the task was cancelled.
    Cancelled,
}

/// What a task's run cost in its pool (PLAN.md 3.6), which the core adds to the task's run in its
/// root's pass beside `run_seconds` (`ace_core::metrics`). Each is None where the pool doesn't
/// know it, and so is either from a pool built before it sent them. A worker sends them in its end
/// request's headers (`ANALYZE_SECONDS_HEADER`, `CPU_SECONDS_HEADER`), not in its body, so the body
/// stays a `TaskEnd` read in one pass, and a core that doesn't know them ignores them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCost {
    /// How long the module's `analyze` took, with the checks before it that can skip the task
    /// (`ace_sdk::module::run_parser`, `run_lookup`), timed in the process that ran it. None when the
    /// module never answered, as a task process that crashed or was killed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analyze_seconds: Option<f64>,
    /// The user and system CPU of the task's own process and of the tool processes it had run
    /// (`crate::tools`), read from their rusage when the pool reaped them. None for a task that
    /// shares its process, as a lookup's, and for one whose rusage couldn't be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<f64>,
}

/// The end request's header with `RunCost::analyze_seconds`, a decimal number of seconds.
pub const ANALYZE_SECONDS_HEADER: &str = "x-ace-rs-analyze-seconds";
/// The end request's header with `RunCost::cpu_seconds`, a decimal number of seconds.
pub const CPU_SECONDS_HEADER: &str = "x-ace-rs-cpu-seconds";

/// A worker asking where to upload a file a module wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadRequest {
    pub sha256: Sha256,
    pub size: u64,
}

/// One field of a result that failed its schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldError {
    /// A JSON pointer, such as `/details/attachment_count`.
    pub path: String,
    pub message: String,
}

/// An error the API answers with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    pub error: String,
    /// For a result that failed its schema, each field that failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldError>,
}

/// A failed task as `ace task replay` sees it: the leased form, with fresh download URLs.
pub type ReplayTask = LeasedTask;

/// A pool asking for a GUI command (PLAN.md 5.12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandLeaseRequest {
    pub worker: String,
    #[serde(default)]
    pub wait_seconds: u64,
}

/// A GUI command a pool holds the lease on: the words after `ace`, and how long it may run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasedCommand {
    pub id: i64,
    pub argv: Vec<String>,
    pub timeout_seconds: u32,
    /// How long from now until its deadline, by the core's clock: the pool kills it then.
    pub deadline_seconds: f64,
    /// How long each report extends the lease.
    pub lease_seconds: f64,
}

/// What a running command has written so far, which also renews its lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandReport {
    pub output: String,
    pub output_truncated: bool,
}

/// The core's answer to a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandReply {
    /// Someone cancelled it: kill it and end it as cancelled.
    pub cancel_requested: bool,
}

/// How a command ended, as its pool saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum CommandOutcome {
    /// It exited with this code.
    Completed { exit_code: i32 },
    /// It was killed at its deadline.
    TimedOut,
    /// It was killed because someone cancelled it.
    Cancelled,
    /// It didn't run, or a signal killed it.
    Failed { error: String },
    /// Its pool stopped while it ran, and killed it.
    Abandoned { error: String },
}

/// A command's end: how, and all it wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandEnd {
    pub outcome: CommandOutcome,
    pub output: String,
    pub output_truncated: bool,
}

/// How a file task's input bytes travel in an SQS delivery message so a Lambda parser function's
/// IAM role needs no S3 permissions (PLAN.md 8.7, 0007 *Containment*).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliveryInput {
    /// Small file bytes carried directly in the SQS message, base64-encoded.
    Inline {
        sha256: Sha256,
        size: u64,
        data_base64: String,
    },
    /// Larger file bytes fetched over a presigned S3 GET URL without IAM credentials.
    Presigned {
        sha256: Sha256,
        size: u64,
        download: Presigned,
    },
}

/// JSON body sent to SQS for each deliverable task, action or command (PLAN.md 8.6, 8.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeliveryMessage {
    Task {
        id: i64,
        root_id: Uuid,
        module: String,
        /// Short-lived token scoped strictly to claiming and reporting this task id (PLAN.md 8.7).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report_token: Option<String>,
        /// File input carried inline or via a presigned S3 URL (PLAN.md 8.7).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<DeliveryInput>,
    },
    Action {
        id: i64,
        action_kind: String,
        handler: String,
    },
    Command {
        id: i64,
    },
    Scan {
        id: i64,
        root_id: Uuid,
        scanner: String,
    },
}

fn keep_by_default() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if passes a reference
fn is_kept(keep: &bool) -> bool {
    *keep
}
