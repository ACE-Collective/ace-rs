//! How the report shows a call's outcome.

use std::io;

use serde_json::{Value, json};

/// A call that succeeded, with what it returned.
pub fn ok(detail: Value) -> Value {
    json!({ "ok": true, "detail": detail })
}

/// A call that failed, with its errno, the errno's name and the system's text for it.
pub fn failed(error: &io::Error) -> Value {
    let errno = error.raw_os_error();
    json!({
        "ok": false,
        "errno": errno,
        "errno_name": errno.map(errno_name),
        "error": error.to_string(),
    })
}

/// A failure that isn't a system call's, such as a library's error, with its whole chain.
pub fn failed_with(error: &dyn std::error::Error) -> Value {
    let mut chain = vec![error.to_string()];
    let mut source = error.source();
    while let Some(next) = source {
        let text = next.to_string();
        // some errors print their source in their own text already
        if !chain.last().is_some_and(|last| last.ends_with(&text)) {
            chain.push(text);
        }
        source = next.source();
    }
    // the last link is usually the system call's error, which carries the errno
    let errno = chain
        .last()
        .and_then(|text| text.rsplit_once("os error "))
        .and_then(|(_, rest)| rest.trim_end_matches(')').parse::<i32>().ok());
    json!({
        "ok": false,
        "errno": errno,
        "errno_name": errno.map(errno_name),
        "error": chain.join(": "),
    })
}

/// The symbolic name of the errnos these calls return.
pub fn errno_name(errno: i32) -> &'static str {
    match errno {
        libc::EPERM => "EPERM",
        libc::ENOENT => "ENOENT",
        libc::ESRCH => "ESRCH",
        libc::EINTR => "EINTR",
        libc::E2BIG => "E2BIG",
        libc::EBADF => "EBADF",
        libc::EAGAIN => "EAGAIN",
        libc::ENOMEM => "ENOMEM",
        libc::EACCES => "EACCES",
        libc::EFAULT => "EFAULT",
        libc::EBUSY => "EBUSY",
        libc::EEXIST => "EEXIST",
        libc::EINVAL => "EINVAL",
        libc::EROFS => "EROFS",
        libc::ENOSYS => "ENOSYS",
        libc::EOPNOTSUPP => "EOPNOTSUPP",
        _ => "other",
    }
}
