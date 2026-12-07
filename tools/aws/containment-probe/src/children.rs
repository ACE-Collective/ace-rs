//! The probe's children: each is this binary run again with `child <name>`, which tries one set of
//! steps and writes each step's outcome as a JSON line on stdout. The parent reads the lines and
//! how the child ended, so a child the kernel kills still says what it got through.
//!
//! - `steps`: (a) `prctl(PR_SET_NO_NEW_PRIVS, 1)`, (b) a Landlock ruleset built as ace-pool builds
//!   its own and applied to the child, (c) a seccomp filter installed with TSYNC that kills at
//!   `execve`, then an `execve`, which should end the child with SIGSYS.
//! - `listener`: (a), then (d) a seccomp filter installed with `SECCOMP_FILTER_FLAG_NEW_LISTENER`
//!   that hands `execve` to its listener; a thread of the child answers "continue", and the child
//!   execs itself as `child exec-continued`, which reports that the exec went through.
//! - `contain`: ace-pool's real `contain()`, then a read and an `execve` it should stop.
//!
//! Each step runs even when one before it failed, so the report has every errno.

use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr, Scope,
};
use serde_json::{Value, json};

use crate::{environment, report, seccomp};

/// How long a child may run. Every child's steps take milliseconds; one still running after this
/// is stuck, most likely at an exec its listener never answered, and is killed.
const CHILD_DEADLINE: Duration = Duration::from_secs(10);

/// The ABI ace-pool requires and the one it asks for where the kernel has it
/// (`REQUIRED_LANDLOCK_ABI` and `TARGET_LANDLOCK_ABI` in `containment.rs`).
const REQUIRED_LANDLOCK_ABI: ABI = ABI::V4;
const TARGET_LANDLOCK_ABI: ABI = ABI::V7;

/// Runs the child `name` and returns what it reported and how it ended.
pub fn spawn(name: &str) -> Value {
    let started = Instant::now();
    let child = Command::new("/proc/self/exe")
        .args(["child", name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(e) => return json!({ "spawned": report::failed(&e) }),
    };
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if started.elapsed() >= CHILD_DEADLINE => {
                timed_out = true;
                if let Err(e) = child.kill() {
                    eprintln!("containment-probe: killing the stuck child {name}: {e}");
                }
                break child.wait();
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => break Err(e),
        }
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut out) = child.stdout.take()
        && let Err(e) = out.read_to_string(&mut stdout)
    {
        stderr.push_str(&format!("[probe: reading stdout: {e}]\n"));
    }
    if let Some(mut err) = child.stderr.take()
        && let Err(e) = err.read_to_string(&mut stderr)
    {
        stderr.push_str(&format!("[probe: reading stderr: {e}]\n"));
    }
    let steps: Vec<Value> = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|_| json!({ "unparsed": line })))
        .collect();
    let ended = match status {
        Ok(status) => match (status.code(), status.signal()) {
            (Some(code), _) => json!({ "exit_code": code }),
            (None, Some(signal)) => json!({
                "signal": signal,
                "signal_name": signal_name(signal),
                "killed_by_sigsys": signal == libc::SIGSYS,
            }),
            _ => json!({ "status": format!("{status:?}") }),
        },
        Err(e) => json!({ "wait": report::failed(&e) }),
    };
    json!({
        "steps": steps,
        "ended": ended,
        "timed_out": timed_out,
        "stderr": stderr,
        "millis": started.elapsed().as_millis() as u64,
    })
}

fn signal_name(signal: i32) -> &'static str {
    match signal {
        libc::SIGSYS => "SIGSYS",
        libc::SIGKILL => "SIGKILL",
        libc::SIGABRT => "SIGABRT",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGXCPU => "SIGXCPU",
        _ => "other",
    }
}

/// The child's side: runs the steps of `name` and returns its exit code.
pub fn run(name: &str) -> i32 {
    match name {
        "steps" => steps(),
        "listener" => listener(),
        "contain" => contain(),
        "exec-continued" => {
            emit(
                "d.exec_continued",
                report::ok(json!("the listener let the exec through")),
            );
            0
        }
        "after-exec" => {
            emit(
                "exec_was_not_stopped",
                json!({ "ok": false, "error": "the exec ran despite the filter" }),
            );
            0
        }
        other => crate::remaining::run(other).unwrap_or_else(|| {
            emit("unknown_child", json!({ "ok": false, "error": other }));
            2
        }),
    }
}

/// Writes one step's outcome as a line, flushed, so it survives the child being killed next.
pub(crate) fn emit(step: &str, outcome: Value) {
    let line = json!({ "step": step, "outcome": outcome });
    let mut out = io::stdout().lock();
    // nowhere else to report a failure to write the report
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        std::process::exit(3);
    }
}

fn steps() -> i32 {
    emit("status_before", environment::status_fields());
    emit("a.no_new_privs", no_new_privs());
    emit("b.landlock", landlock());
    emit("b.landlock_check", open_refused("/proc/self/status"));
    match seccomp::install_kill_exec() {
        Ok(()) => emit("c.seccomp_tsync_kill_exec", report::ok(json!("installed"))),
        Err(e) => {
            emit("c.seccomp_tsync_kill_exec", report::failed(&e));
            return 0;
        }
    }
    // Landlock now refuses /proc/self/status, so the filter's count can't be read back here.
    emit("c.execve", json!({ "attempting": true }));
    let e = Command::new("/proc/self/exe")
        .args(["child", "after-exec"])
        .exec();
    emit("c.execve_returned", report::failed(&e));
    0
}

fn listener() -> i32 {
    emit("a.no_new_privs", no_new_privs());
    let listener = match seccomp::install_notify_exec() {
        Ok(listener) => listener,
        Err(e) => {
            emit("d.seccomp_new_listener", report::failed(&e));
            return 0;
        }
    };
    emit(
        "d.seccomp_new_listener",
        report::ok(json!(format!("{listener:?}"))),
    );
    // The thread answers the exec below. It reports the notification before it answers: once the
    // answer lets the exec go on, the exec kills this thread, and a line written after could be
    // lost. If it can't receive or answer, it ends the child, which is otherwise stuck in the exec
    // until the parent's deadline.
    std::thread::spawn(move || {
        let notification = match seccomp::receive_one(&listener) {
            Ok(notification) => notification,
            Err(e) => {
                emit("d.notification_received", report::failed(&e));
                std::process::exit(4);
            }
        };
        emit(
            "d.notification_received",
            report::ok(json!({ "syscall_nr": notification.data.nr, "id": notification.id })),
        );
        if let Err(e) = seccomp::let_continue(&listener, notification.id) {
            emit("d.notification_answered", report::failed(&e));
            std::process::exit(4);
        }
    });
    let e = Command::new("/proc/self/exe")
        .args(["child", "exec-continued"])
        .exec();
    emit("d.execve_returned", report::failed(&e));
    0
}

fn no_new_privs() -> Value {
    let (yes, unused): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, yes, unused, unused, unused) } != 0 {
        return report::failed(&io::Error::last_os_error());
    }
    report::ok(json!("set"))
}

/// The ruleset ace-pool's `restrict_files_and_ports` builds, with no paths or ports allowed.
fn landlock() -> Value {
    let restricted = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(REQUIRED_LANDLOCK_ABI))
        .and_then(|r| r.handle_access(AccessNet::from_all(REQUIRED_LANDLOCK_ABI)))
        .map(|r| r.set_compatibility(CompatLevel::BestEffort))
        .and_then(|r| r.handle_access(AccessFs::from_all(TARGET_LANDLOCK_ABI)))
        .and_then(|r| r.scope(Scope::from_all(TARGET_LANDLOCK_ABI)))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self());
    match restricted {
        Ok(status) => report::ok(json!({
            "ruleset": format!("{:?}", status.ruleset),
            "landlock": format!("{:?}", status.landlock),
            "no_new_privs": status.no_new_privs,
        })),
        Err(e) => report::failed_with(&e),
    }
}

/// Whether opening `path` is refused, as Landlock should refuse it.
fn open_refused(path: &str) -> Value {
    match std::fs::File::open(path) {
        Ok(_) => json!({ "ok": false, "error": format!("{path} opened") }),
        Err(e) => {
            let refused = e.raw_os_error() == Some(libc::EACCES);
            json!({ "ok": refused, "open": report::failed(&e) })
        }
    }
}

#[cfg(feature = "ace-pool")]
fn contain() -> i32 {
    use ace_pool::containment::{SandboxProfile, contain};
    let profile = SandboxProfile {
        address_space_bytes: 1024 * 1024 * 1024,
        cpu_seconds: 30,
        ..SandboxProfile::default()
    };
    emit("status_before", environment::status_fields());
    match contain(&profile) {
        Ok(contained) => emit(
            "contain",
            report::ok(json!({
                "landlock_abi": format!("{:?}", contained.landlock_abi),
                "landlock_fully_enforced": contained.landlock_fully_enforced,
            })),
        ),
        Err(e) => {
            emit("contain", report::failed_with(&e));
            return 0;
        }
    }
    emit("landlock_check", open_refused("/proc/self/status"));
    emit("execve", json!({ "attempting": true }));
    let e = Command::new("/proc/self/exe")
        .args(["child", "after-exec"])
        .exec();
    emit("execve_returned", report::failed(&e));
    0
}

#[cfg(not(feature = "ace-pool"))]
fn contain() -> i32 {
    emit(
        "contain",
        json!({ "skipped": "built without the ace-pool feature" }),
    );
    0
}
