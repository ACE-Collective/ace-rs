//! What the probe reads about the machine and its own process, without changing either.

use std::ffi::CStr;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::report;

/// The file an invocation leaves in /tmp for the next one to find. Finding it means a warm start
/// kept /tmp, even if the process itself was new.
const MARKER: &str = "/tmp/containment-probe.marker";

/// `LANDLOCK_CREATE_RULESET_VERSION`, from the kernel's `landlock.h`.
const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;

pub fn report(request_id: Option<&str>) -> Value {
    json!({
        "uname": uname(),
        "arch": std::env::consts::ARCH,
        "execution_env": std::env::var("AWS_EXECUTION_ENV").ok(),
        "lsm": read_trimmed("/sys/kernel/security/lsm"),
        "seccomp_actions_avail": read_trimmed("/proc/sys/kernel/seccomp/actions_avail"),
        "status": status_fields(),
        "ids": ids(),
        "tmp": tmp(request_id),
    })
}

/// The Landlock ABI the kernel has, as `landlock_create_ruleset(NULL, 0, VERSION)` returns it.
pub fn landlock_abi() -> Value {
    // SAFETY: with the VERSION flag the call reads no attribute and takes no other argument.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        report::failed(&io::Error::last_os_error())
    } else {
        report::ok(json!(abi))
    }
}

fn uname() -> Value {
    // SAFETY: utsname is plain bytes, and uname fills it.
    let mut name: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: uname writes one utsname, which lives for the call.
    if unsafe { libc::uname(&mut name) } != 0 {
        return report::failed(&io::Error::last_os_error());
    }
    let field = |bytes: &[libc::c_char]| {
        // SAFETY: the kernel NUL-terminates each field within its array.
        unsafe { CStr::from_ptr(bytes.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    json!({
        "sysname": field(&name.sysname),
        "release": field(&name.release),
        "version": field(&name.version),
        "machine": field(&name.machine),
    })
}

/// A file's text, or why it couldn't be read.
fn read_trimmed(path: &str) -> Value {
    match fs::read_to_string(path) {
        Ok(text) => json!(text.trim()),
        Err(e) => report::failed(&e),
    }
}

/// The lines of `/proc/self/status` that say what already constrains the process.
pub fn status_fields() -> Value {
    const FIELDS: [&str; 7] = [
        "Seccomp",
        "Seccomp_filters",
        "NoNewPrivs",
        "CapEff",
        "CapPrm",
        "CapBnd",
        "Threads",
    ];
    let status = match fs::read_to_string("/proc/self/status") {
        Ok(status) => status,
        Err(e) => return report::failed(&e),
    };
    let mut found = Map::new();
    for line in status.lines() {
        if let Some((key, value)) = line.split_once(':')
            && FIELDS.contains(&key)
        {
            found.insert(key.to_owned(), json!(value.trim()));
        }
    }
    Value::Object(found)
}

fn ids() -> Value {
    // SAFETY: these calls take nothing and can't fail.
    let (uid, euid, gid, egid) = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    json!({ "uid": uid, "euid": euid, "gid": gid, "egid": egid })
}

/// Whether /tmp takes a file, and what an earlier invocation left there.
fn tmp(request_id: Option<&str>) -> Value {
    let previous = match fs::read_to_string(MARKER) {
        Ok(text) => json!({ "found": true, "contents": text.trim() }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => json!({ "found": false }),
        Err(e) => json!({ "found": null, "read": report::failed(&e) }),
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    let mark = format!(
        "pid {} at unix time {now}, request {}",
        std::process::id(),
        request_id.unwrap_or("none")
    );
    let written = match fs::write(Path::new(MARKER), &mark) {
        Ok(()) => json!(true),
        Err(e) => report::failed(&e),
    };
    json!({
        "previous_marker": previous,
        "writable": written,
        "marker_written": mark,
    })
}
