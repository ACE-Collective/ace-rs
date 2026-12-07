# What of ace-pool's containment works on Lambda

0007 (*Containment*, Q16) asked whether ace-pool's containment of a hostile task (Landlock, `no_new_privs` and a seccomp filter, `crates/ace-pool/src/containment.rs`) works on AWS Lambda. Two third-party reports said Lambda refuses `PR_SET_NO_NEW_PRIVS`, and AWS documents nothing either way. `tools/aws/containment-probe` answers it by trying. It doesn't work, and of what a weaker containment could use, only rlimits are left.

Measured on 2026-12-07 in us-east-2, on four invocations of each of two versions of the probe: zip functions on the `provided.al2023` runtime, arm64 and x86_64, 512 MB, each invoked twice in a row. The reports are in `lambda-containment/`: `first/` from the probe's first version, `remaining/` from the version with `remaining.rs`, which runs the first version's checks too. The two versions, both architectures, and the cold and warm invocation of each agree on every check below. The image form wasn't run: the kernel and the filter belong to Lambda's platform, not to the package.

## The environment

- Kernel `5.10.255-273-275.1133.amzn2.{aarch64,x86_64}.microvm` on both architectures. Lambda's own, whatever the runtime: `provided.al2023` is Amazon Linux 2023's user space on Amazon Linux 2's kernel.
- The handler already runs with `NoNewPrivs: 1`, `Seccomp: 2` and six seccomp filters, every capability set empty. `/sys/kernel/security/lsm` doesn't exist.
- Warm reuse: each function's second invocation ran in the first's process (`invocations_in_this_process` 2) and found the first's file in `/tmp`.

## What it refuses

| Call | Result |
|---|---|
| `landlock_create_ruleset` (ABI query) | `ENOSYS`: Landlock arrived in 5.13 |
| `prctl(PR_SET_NO_NEW_PRIVS)`, though it is already set | `EPERM` |
| `seccomp(SECCOMP_SET_MODE_FILTER)`, with TSYNC or `NEW_LISTENER` | `EPERM` |
| ace-pool's `contain()` | fails at its first step, "setting no_new_privs" |
| every other `prctl` tried: `PR_GET_NO_NEW_PRIVS`, `PR_GET_SECCOMP`, `PR_GET_DUMPABLE`, `PR_SET_PDEATHSIG`, `PR_SET_DUMPABLE` 0 | `EPERM`: Lambda's filter refuses `prctl` whole |
| `unshare` of a network namespace, a user namespace or a mount namespace | `EPERM`, though `max_user_namespaces` is 2147483647 |
| `chroot` | `EPERM` |
| `ptrace(PTRACE_TRACEME)` | `EPERM`, so no tracer can filter a child's calls either |

## What it allows

- **`setrlimit`** on every resource ace-pool bounds: `RLIMIT_AS`, `CPU`, `FSIZE`, `NOFILE`, `CORE` and `NPROC`. With `RLIMIT_NPROC` 0, a fork fails with `EAGAIN`: a task's process can't start another.
- **Child processes and `execve`**, which the probe's own children need.

## What a task's process can reach

- **The handler's environment**, through `/proc/<ppid>/environ`: every `AWS_` variable, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` among them, the function role's credentials. `PR_SET_DUMPABLE` 0, which would hide it, is refused. The probe reports the variables' names only.
- **The runtime API**, `AWS_LAMBDA_RUNTIME_API` (169.254.100.1:9001 here): a TCP connection opens. It is local to the execution environment, so no VPC setting removes it. The probe sends nothing on it.
- **The handler's memory**, through `/proc/<ppid>/mem`, wasn't tried. The same check that lets the child read the environment (same user, dumpable) usually lets it read memory too, so a design should assume it can.

What these results could be other than Lambda's rule: one region and one memory size, on one day; a filter that differs by runtime or by function setting would show only on another. Both architectures and both versions agree, and the refusals are `EPERM` from a filter, not `ENOSYS` from a missing call, except Landlock's.
