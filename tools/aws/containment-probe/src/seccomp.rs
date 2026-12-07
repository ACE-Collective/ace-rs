//! The two seccomp filters the probe installs, in the shape of ace-pool's
//! (`crates/ace-pool/src/containment/seccomp.rs`), which keeps its own private:
//!
//! - `install_kill_exec`: kills the process at `execve` or `execveat`, installed with TSYNC, as
//!   ace-pool's parser filter is.
//! - `install_notify_exec`: hands `execve` and `execveat` to a listener, installed with
//!   `SECCOMP_FILTER_FLAG_NEW_LISTENER`, as ace-pool's tool filter is.
//!
//! Both kill a call from another architecture, as ace-pool's do.

use std::io;
use std::mem::offset_of;
use std::os::fd::{FromRawFd, OwnedFd};

use libc::{
    BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, SECCOMP_RET_ALLOW,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_USER_NOTIF, seccomp_data, sock_filter, sock_fprog,
};

/// This architecture's `AUDIT_ARCH_*` value, from the kernel's `audit.h`.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("the probe knows x86_64 and aarch64 only");

/// Installs, on every thread, a filter that kills the process at an exec.
pub fn install_kill_exec() -> io::Result<()> {
    let filter = exec_filter(SECCOMP_RET_KILL_PROCESS);
    let result = seccomp_set_filter(&filter, libc::SECCOMP_FILTER_FLAG_TSYNC)?;
    match result {
        0 => Ok(()),
        thread => Err(io::Error::other(format!(
            "thread {thread} could not take the filter"
        ))),
    }
}

/// Installs a filter that hands each exec to the returned listener.
pub fn install_notify_exec() -> io::Result<OwnedFd> {
    let filter = exec_filter(SECCOMP_RET_USER_NOTIF);
    let fd = seccomp_set_filter(&filter, libc::SECCOMP_FILTER_FLAG_NEW_LISTENER)?;
    let fd = i32::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: the call returned a new descriptor, which nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Waits for one notification on `listener` and returns it, the call still held.
pub fn receive_one(listener: &OwnedFd) -> io::Result<libc::seccomp_notif> {
    use std::os::fd::AsRawFd;
    // SAFETY: seccomp_notif is plain integers, and the kernel wants it zeroed.
    let mut notification: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    // SAFETY: the ioctl writes one seccomp_notif, which lives for the call. It blocks until a
    // call is handed over; the parent's deadline on this child bounds it.
    if unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_RECV,
            &mut notification,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(notification)
}

/// Lets the held call `id` go ahead.
pub fn let_continue(listener: &OwnedFd, id: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let response = libc::seccomp_notif_resp {
        id,
        val: 0,
        error: 0,
        flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32,
    };
    // SAFETY: the ioctl reads one seccomp_notif_resp, which lives for the call.
    if unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            &response,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn seccomp_set_filter(filter: &[sock_filter], flags: libc::c_ulong) -> io::Result<libc::c_long> {
    let program = sock_fprog {
        len: u16::try_from(filter.len()).expect("the filter is a few instructions long"),
        // the kernel only reads it, and the field is `*mut` because the struct is C's
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: the kernel copies the program during the call, and `filter` outlives the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER),
            flags,
            &program as *const sock_fprog,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Kill a foreign architecture's call, return `action` for an exec, allow the rest.
fn exec_filter(action: u32) -> Vec<sock_filter> {
    let execve = u32::try_from(libc::SYS_execve).expect("a small number");
    let execveat = u32::try_from(libc::SYS_execveat).expect("a small number");
    vec![
        load(offset_of!(seccomp_data, arch)),
        jump(AUDIT_ARCH, 1, 0),
        ret(SECCOMP_RET_KILL_PROCESS),
        load(offset_of!(seccomp_data, nr)),
        jump(execve, 2, 0),
        jump(execveat, 1, 0),
        ret(SECCOMP_RET_ALLOW),
        ret(action),
    ]
}

fn load(offset: usize) -> sock_filter {
    sock_filter {
        code: (BPF_LD | BPF_W | BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: u32::try_from(offset).expect("seccomp_data is small"),
    }
}

fn jump(value: u32, if_true: u8, if_false: u8) -> sock_filter {
    sock_filter {
        code: (BPF_JMP | BPF_JEQ | BPF_K) as u16,
        jt: if_true,
        jf: if_false,
        k: value,
    }
}

fn ret(action: u32) -> sock_filter {
    sock_filter {
        code: (BPF_RET | BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: action,
    }
}
