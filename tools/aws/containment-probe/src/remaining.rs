//! What's left to contain a task with where `no_new_privs`, seccomp and Landlock are refused, as
//! Lambda refuses them: four more children, each writing its steps as `children.rs`'s do.
//!
//! - `limits`: (e) `setrlimit` on each resource ace-pool bounds, then whether `RLIMIT_NPROC` 0
//!   stops a fork.
//! - `namespaces`: (f) the sysctls that allow user namespaces, `unshare` of a network namespace
//!   without and then within a user namespace, a mount namespace with a tmpfs over /tmp, a
//!   `chroot`, and whether the network namespace cuts the Lambda runtime API off.
//! - `ptrace`: (g) a forked tracee stops itself, and the child, its tracer, follows its system
//!   calls and turns its `execve` into an invalid call: a filter that needs no seccomp.
//! - `exposure`: (h) which other `prctl` calls the platform allows, and (i) what a task process
//!   can reach of its supervisor: the handler's environment through /proc, whether
//!   `PR_SET_DUMPABLE` 0 hides a process's, and the runtime API's port.
//!
//! Every step runs even when one before it failed. The environment is reported by the names of its
//! `AWS_` variables only, never their values.

use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};

use crate::children::emit;
use crate::report;

pub fn run(name: &str) -> Option<i32> {
    Some(match name {
        "limits" => limits(),
        "namespaces" => namespaces(),
        "ptrace" => ptrace(),
        "exposure" => exposure(),
        _ => return None,
    })
}

fn last_error() -> Value {
    report::failed(&io::Error::last_os_error())
}

fn read_file(path: &str) -> Value {
    match std::fs::read_to_string(path) {
        Ok(text) => report::ok(json!(text.trim())),
        Err(e) => report::failed(&e),
    }
}

/// Forks, runs `in_child` in the copy, which exits with what it returns, and waits for it. The
/// children here are single-threaded, so the copy inherits no lock another thread held.
fn fork_and_wait(in_child: impl FnOnce() -> i32) -> Value {
    // SAFETY: the caller is single-threaded (an exec'd child of the probe).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return last_error();
    }
    if pid == 0 {
        let code = in_child();
        // SAFETY: _exit ends the forked copy without running the parent's exit handlers.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: waits for the child just forked. The probe's parent bounds the whole child's time.
    if unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        return last_error();
    }
    if libc::WIFEXITED(status) {
        json!({ "ok": true, "exit_code": libc::WEXITSTATUS(status) })
    } else {
        json!({ "ok": true, "signal": libc::WTERMSIG(status) })
    }
}

fn limits() -> i32 {
    let limits: [(&str, libc::__rlimit_resource_t, libc::rlim_t); 6] = [
        ("e.rlimit_as", libc::RLIMIT_AS, 1024 * 1024 * 1024),
        ("e.rlimit_cpu", libc::RLIMIT_CPU, 30),
        ("e.rlimit_fsize", libc::RLIMIT_FSIZE, 64 * 1024 * 1024),
        ("e.rlimit_nofile", libc::RLIMIT_NOFILE, 64),
        ("e.rlimit_core", libc::RLIMIT_CORE, 0),
        ("e.rlimit_nproc", libc::RLIMIT_NPROC, 0),
    ];
    for (step, resource, value) in limits {
        let limit = libc::rlimit {
            rlim_cur: value,
            rlim_max: value,
        };
        // SAFETY: a valid rlimit for one of this process's resources.
        let outcome = if unsafe { libc::setrlimit(resource, &limit) } == 0 {
            report::ok(json!(value))
        } else {
            last_error()
        };
        emit(step, outcome);
    }
    // RLIMIT_NPROC counts the user's processes, and the handler is one, so a fork should fail.
    let fork = fork_and_wait(|| 0);
    let stopped = fork.get("errno_name") == Some(&json!("EAGAIN"));
    emit(
        "e.fork_after_nproc_0",
        json!({ "ok": stopped, "fork": fork }),
    );
    0
}

fn unshare(step: &str, flags: libc::c_int) -> bool {
    // SAFETY: unshare takes flags only.
    let ok = unsafe { libc::unshare(flags) } == 0;
    emit(
        step,
        if ok {
            report::ok(json!("unshared"))
        } else {
            last_error()
        },
    );
    ok
}

fn namespaces() -> i32 {
    emit(
        "f.max_user_namespaces",
        read_file("/proc/sys/user/max_user_namespaces"),
    );
    emit(
        "f.unprivileged_userns_clone",
        read_file("/proc/sys/kernel/unprivileged_userns_clone"),
    );
    unshare("f.unshare_net_alone", libc::CLONE_NEWNET);
    if unshare("f.unshare_user", libc::CLONE_NEWUSER) {
        unshare("f.unshare_net_in_user", libc::CLONE_NEWNET);
        emit("f.runtime_api_after_net", runtime_api());
    }
    // Within the user namespace, if it was made; the chroot below is tried either way.
    if unshare("f.unshare_mount", libc::CLONE_NEWNS) {
        let (source, target, fstype) = (c"tmpfs", c"/tmp", c"tmpfs");
        // SAFETY: valid C strings; a fresh tmpfs over /tmp in this mount namespace only.
        let mounted = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                std::ptr::null(),
            )
        } == 0;
        emit(
            "f.mount_tmpfs_tmp",
            if mounted {
                report::ok(json!(
                    std::path::Path::new("/tmp/containment-probe.marker").exists()
                ))
            } else {
                last_error()
            },
        );
    }
    // SAFETY: a valid C string.
    let chrooted = unsafe { libc::chroot(c"/tmp".as_ptr()) } == 0;
    emit(
        "f.chroot",
        if chrooted {
            report::ok(json!("/tmp"))
        } else {
            last_error()
        },
    );
    0
}

/// Whether a TCP connection to the Lambda runtime API opens. Nothing is sent, so no invocation is
/// taken or answered.
fn runtime_api() -> Value {
    let Ok(api) = std::env::var("AWS_LAMBDA_RUNTIME_API") else {
        return json!({ "skipped": "AWS_LAMBDA_RUNTIME_API isn't set" });
    };
    let addr: Option<SocketAddr> = api.to_socket_addrs().ok().and_then(|mut a| a.next());
    let Some(addr) = addr else {
        return json!({ "ok": false, "error": format!("can't resolve {api}") });
    };
    match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
        Ok(_) => report::ok(json!(format!("connected to {addr}"))),
        Err(e) => report::failed(&e),
    }
}

/// The tracee's system call number at a syscall stop, and how to change it.
#[cfg(target_arch = "x86_64")]
mod syscall_nr {
    /// `orig_rax`'s offset in `struct user_regs_struct`.
    const ORIG_RAX: usize = 15 * 8;

    pub fn get(pid: libc::pid_t) -> Option<i64> {
        // SAFETY: PEEKUSER of a stopped tracee; -1 with errno set is an error.
        unsafe { *libc::__errno_location() = 0 };
        let nr = unsafe { libc::ptrace(libc::PTRACE_PEEKUSER, pid, ORIG_RAX, 0) };
        (nr != -1 || unsafe { *libc::__errno_location() } == 0).then_some(nr)
    }

    pub fn set(pid: libc::pid_t, nr: i64) -> bool {
        // SAFETY: POKEUSER of a stopped tracee's orig_rax.
        unsafe { libc::ptrace(libc::PTRACE_POKEUSER, pid, ORIG_RAX, nr) == 0 }
    }
}

#[cfg(target_arch = "aarch64")]
mod syscall_nr {
    /// `NT_ARM_SYSTEM_CALL`, the regset that holds the system call number, from `elf.h`.
    const NT_ARM_SYSTEM_CALL: libc::c_int = 0x404;

    fn regset(pid: libc::pid_t, request: libc::c_uint, nr: &mut i32) -> bool {
        let mut iov = libc::iovec {
            iov_base: (nr as *mut i32).cast(),
            iov_len: std::mem::size_of::<i32>(),
        };
        // SAFETY: GETREGSET or SETREGSET of a stopped tracee, with an iovec over one i32.
        unsafe { libc::ptrace(request, pid, NT_ARM_SYSTEM_CALL, &mut iov) == 0 }
    }

    pub fn get(pid: libc::pid_t) -> Option<i64> {
        let mut nr = 0;
        regset(pid, libc::PTRACE_GETREGSET, &mut nr).then_some(i64::from(nr))
    }

    pub fn set(pid: libc::pid_t, nr: i64) -> bool {
        let mut nr = nr as i32;
        regset(pid, libc::PTRACE_SETREGSET, &mut nr)
    }
}

/// How many stops the tracer follows before it gives up on seeing the exec. The tracee makes a few
/// dozen calls before it.
const MAX_STOPS: usize = 10_000;

fn ptrace() -> i32 {
    emit(
        "g.yama_ptrace_scope",
        read_file("/proc/sys/kernel/yama/ptrace_scope"),
    );
    // SAFETY: this child is single-threaded (an exec'd child of the probe).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        emit("g.fork", last_error());
        return 0;
    }
    if pid == 0 {
        tracee();
    }
    let mut status = 0;
    // SAFETY: waits for the tracee's SIGSTOP; the probe's parent bounds this child's time.
    if unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        emit("g.tracee_stopped", last_error());
        return 0;
    }
    if !libc::WIFSTOPPED(status) {
        emit(
            "g.tracee_stopped",
            json!({ "ok": false, "status": status, "exited": libc::WIFEXITED(status) }),
        );
        return 0;
    }
    emit("g.tracee_stopped", report::ok(json!(libc::WSTOPSIG(status))));
    let options = libc::PTRACE_O_TRACESYSGOOD | libc::PTRACE_O_EXITKILL;
    // SAFETY: SETOPTIONS on the stopped tracee.
    let set = unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, pid, 0, options) } == 0;
    emit(
        "g.setoptions",
        if set {
            report::ok(json!("TRACESYSGOOD|EXITKILL"))
        } else {
            last_error()
        },
    );
    let mut signal = 0;
    let mut entering = true;
    for _ in 0..MAX_STOPS {
        // SAFETY: resumes the tracee to its next syscall stop, passing on a signal it got.
        if unsafe { libc::ptrace(libc::PTRACE_SYSCALL, pid, 0, signal) } != 0 {
            emit("g.resume", last_error());
            return 0;
        }
        signal = 0;
        // SAFETY: as above.
        if unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
            emit("g.wait", last_error());
            return 0;
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            emit(
                "g.tracee_ended",
                json!({
                    "exit_code": libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)),
                    "signal": libc::WIFSIGNALED(status).then(|| libc::WTERMSIG(status)),
                }),
            );
            return 0;
        }
        let stop = libc::WSTOPSIG(status);
        if stop != (libc::SIGTRAP | 0x80) {
            signal = stop;
            continue;
        }
        if entering && syscall_nr::get(pid) == Some(libc::SYS_execve) {
            emit("g.execve_seen", report::ok(json!(libc::SYS_execve)));
            let denied = syscall_nr::set(pid, -1);
            emit(
                "g.execve_denied",
                if denied {
                    report::ok(json!("set to -1"))
                } else {
                    last_error()
                },
            );
        }
        entering = !entering;
    }
    emit(
        "g.gave_up",
        json!({ "ok": false, "error": "no exec within the stops" }),
    );
    0
}

/// The tracee: asks to be traced, stops so its tracer can set options, then tries to exec. With
/// the call denied, the exec returns and the tracee reports what it got (ENOSYS, on both
/// architectures under Docker). If the exec went through, the exec'd child reports
/// `exec_was_not_stopped` instead.
fn tracee() -> ! {
    let null = std::ptr::null_mut::<libc::c_void>();
    // SAFETY: TRACEME takes no other arguments.
    if unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, null, null) } != 0 {
        emit("g.traceme", last_error());
        // SAFETY: ends the forked copy.
        unsafe { libc::_exit(5) };
    }
    emit("g.traceme", report::ok(json!("traced")));
    // SAFETY: stops this process until the tracer resumes it.
    unsafe { libc::raise(libc::SIGSTOP) };
    let e = Command::new("/proc/self/exe")
        .args(["child", "after-exec"])
        .exec();
    emit(
        "g.execve_returned",
        json!({ "ok": true, "exec": report::failed(&e) }),
    );
    // SAFETY: ends the forked copy.
    unsafe { libc::_exit(0) }
}

fn prctl_get(step: &str, option: libc::c_int) {
    // SAFETY: a PR_GET_* option with no other arguments.
    let value = unsafe { libc::prctl(option, 0, 0, 0, 0) };
    emit(
        step,
        if value < 0 {
            last_error()
        } else {
            report::ok(json!(value))
        },
    );
}

fn prctl_set(step: &str, option: libc::c_int, arg: libc::c_ulong) {
    // SAFETY: a PR_SET_* option with one integer argument.
    let ok = unsafe { libc::prctl(option, arg, 0, 0, 0) } == 0;
    emit(
        step,
        if ok {
            report::ok(json!(arg))
        } else {
            last_error()
        },
    );
}

/// The names of the `AWS_` variables in a process's environment, read through /proc.
fn aws_variable_names(pid: libc::pid_t) -> Value {
    match std::fs::read(format!("/proc/{pid}/environ")) {
        Ok(bytes) => {
            let names: Vec<String> = bytes
                .split(|b| *b == 0)
                .filter_map(|entry| entry.split(|b| *b == b'=').next())
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .filter(|name| name.starts_with("AWS_"))
                .collect();
            report::ok(json!(names))
        }
        Err(e) => report::failed(&e),
    }
}

fn exposure() -> i32 {
    prctl_get("h.get_no_new_privs", libc::PR_GET_NO_NEW_PRIVS);
    prctl_get("h.get_seccomp", libc::PR_GET_SECCOMP);
    prctl_get("h.get_dumpable", libc::PR_GET_DUMPABLE);
    prctl_set(
        "h.set_pdeathsig",
        libc::PR_SET_PDEATHSIG,
        libc::SIGKILL as libc::c_ulong,
    );
    // SAFETY: getppid can't fail.
    let handler = unsafe { libc::getppid() };
    emit("i.handler_environ", aws_variable_names(handler));
    emit("i.runtime_api", runtime_api());
    // This child holds the handler's environment too. A forked copy reads it while the child is
    // dumpable, and again once it isn't.
    // SAFETY: getpid can't fail.
    let me = unsafe { libc::getpid() };
    let read = move || {
        let readable = aws_variable_names(me)
            .get("ok")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        i32::from(readable)
    };
    emit(
        "i.copy_reads_dumpable",
        json!({ "read_exit_1_if_readable": fork_and_wait(read) }),
    );
    prctl_set("h.set_dumpable_0", libc::PR_SET_DUMPABLE, 0);
    emit(
        "i.copy_reads_undumpable",
        json!({ "read_exit_1_if_readable": fork_and_wait(read) }),
    );
    0
}
