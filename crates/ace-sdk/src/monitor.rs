//! Monitor records: ace3's `saq.monitor` (`emit_monitor(monitor, value, identifier)`), which its
//! integrations call when a lookup gives up or a vendor's rate limit pauses everyone, and its
//! monitoring service calls for each check.
//!
//! A record is an INFO log line under the target [`TARGET`], `ace_monitor`, whose message is ace3's
//! ([`message`]: `MONITOR (path): value`, or `MONITOR (path) <identifier> : value`) and whose fields
//! hold the path and the value as JSON on one line. ace3 sends its records to fluent-bit; ace-rs has
//! none, and a record goes where the process's log goes, so `ACE_RS_LOG` must let `ace_monitor`
//! through at INFO.
//!
//! Two kinds of code write one:
//! - A module, through `TaskContext::monitor`, whose record also carries the task's identifiers as
//!   its own fields: `root`, `task` (the queue's id, when the pool gave one), `module` (the task's
//!   component: the module's name, or a named instance's) and `observable`. A filter on the target
//!   finds them without the task's span. A parser's task process relays the record to its
//!   supervisor, which logs it again under `ace_monitor` with the leased task's identifiers in
//!   place of those the process wrote (`ace_pool::task_log`).
//! - The core's scheduled checks (`ace_core::monitoring::emit`), whose records carry `check`, the
//!   check's scheduled task's name, and an `identifier`. Their records are also rows the
//!   administration area's Monitoring page lists; a module's are log lines only, as the pool holds
//!   no database credentials.

use std::fmt::Display;

/// The log target every monitor record is written under.
pub const TARGET: &str = "ace_monitor";

/// A record's message, as ace3's emitter writes it to its log and to stdout (`_format_message`).
pub fn message(path: &str, identifier: Option<&str>, value: &impl Display) -> String {
    match identifier {
        Some(identifier) => format!("MONITOR ({path}) <{identifier}> : {value}"),
        None => format!("MONITOR ({path}): {value}"),
    }
}

/// What a module's record is about, beside its path and value: the task's identifiers.
pub struct TaskIds<'a> {
    pub root: Option<&'a dyn Display>,
    /// The queue's id of the task.
    pub task: Option<i64>,
    /// The task's component: the module's name, or a named instance's.
    pub module: Option<&'a str>,
    pub observable: Option<&'a dyn Display>,
}

/// Writes a module's record, as `TaskContext::monitor` does and as a pool relays one a task
/// process wrote. An identifier that is None is left out.
pub fn write_task_record(path: &str, value: &dyn Display, ids: TaskIds<'_>) {
    tracing::info!(
        target: TARGET,
        path,
        value = %value,
        root = ids.root.map(tracing::field::display),
        task = ids.task,
        module = ids.module.map(tracing::field::display),
        observable = ids.observable.map(tracing::field::display),
        "{}",
        message(path, None, &value)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ace3's `test_emit_monitor_logging_with_identifier`, `test_emit_monitor_stdout` and
    /// `test_emit_monitor_stderr`: a record's line, with and without what it's about.
    #[test]
    fn a_record_s_message_is_ace3_s() {
        assert_eq!(
            message(
                "cas.pool",
                Some("alerts"),
                &serde_json::json!({"objects_present": 3})
            ),
            "MONITOR (cas.pool) <alerts> : {\"objects_present\":3}"
        );
        assert_eq!(
            message(
                "workload.distributed",
                None,
                &serde_json::json!({"workload": []})
            ),
            "MONITOR (workload.distributed): {\"workload\":[]}"
        );
    }
}
