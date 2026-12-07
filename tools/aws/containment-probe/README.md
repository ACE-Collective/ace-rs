# Containment probe for AWS Lambda

A Lambda function that reports whether ace-rs's containment of a hostile task
(`crates/ace-pool/src/containment.rs`) works on Lambda. Two third-party reports
([langwatch/langwatch#10067](https://github.com/langwatch/langwatch/pull/10067), [a thread on
Chromium's headless-dev list](https://groups.google.com/a/chromium.org/g/headless-dev/c/qqbZVZ2IwEw))
say Lambda refuses `prctl(PR_SET_NO_NEW_PRIVS)`, which Landlock and seccomp both need without
`CAP_SYS_ADMIN`, and AWS documents nothing either way. This probe answers it by trying.

It is its own Cargo project, outside ace-rs's workspace, with its own `Cargo.lock`. It depends on
ace-pool by path, for the last check (*What the report says*, `contain`).

## What it does

Each invocation returns one JSON report:

- `probe`: the request id, the handler's pid, and `invocations_in_this_process`, which is above 1
  when Lambda reused a warm process.
- `environment`: `uname`, the architecture, `/sys/kernel/security/lsm`,
  `/proc/sys/kernel/seccomp/actions_avail`, the `Seccomp`, `Seccomp_filters`, `NoNewPrivs`,
  `CapEff`, `CapPrm`, `CapBnd` and `Threads` lines of `/proc/self/status`, the uid and gid, and
  `tmp`: whether /tmp is writable and whether an earlier invocation's marker file was there.
- `landlock_abi`: what `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`
  returns, or its errno.
- `children`: three child processes, each trying steps that change the process, so a refusal or a
  kill can't take the handler down. Each child is the probe's binary run again, which starts with
  one thread, as ace-rs's task processes do; a bare `fork` of the handler, which runs tokio's
  threads, could inherit a lock another thread held.
  - `steps`: (a) `prctl(PR_SET_NO_NEW_PRIVS, 1)`; (b) a Landlock ruleset built as ace-pool builds
    it (ABI 4 required, ABI 7 where the kernel has it), applied to the child, then a check that
    opening `/proc/self/status` is refused; (c) a seccomp filter installed with
    `SECCOMP_FILTER_FLAG_TSYNC` that kills the process at `execve`, then an `execve`.
  - `listener`: (a), then (d) a seccomp filter installed with `SECCOMP_FILTER_FLAG_NEW_LISTENER`
    that hands `execve` to its listener. A thread of the child answers "continue", and the exec
    should go through.
  - `contain`: ace-pool's own `contain()`, then the same open and `execve` it should stop.

- `remaining`: four more children (`src/remaining.rs`), for what a weaker containment could use
  where those steps are refused:
  - `limits`: (e) `setrlimit` on each resource ace-pool bounds, then whether a fork fails under
    `RLIMIT_NPROC` 0.
  - `namespaces`: (f) the user-namespace sysctls, `unshare` of a network namespace without and
    then within a user namespace, a mount namespace with a tmpfs over `/tmp`, and `chroot`.
  - `ptrace`: (g) a forked tracee and its tracer, which turns the tracee's `execve` into an
    invalid call: a filter without seccomp.
  - `exposure`: (h) other `prctl` calls, and (i) what a task's process reaches of its supervisor:
    the names of the `AWS_` variables in the handler's environment, through `/proc` (never their
    values), whether `PR_SET_DUMPABLE` 0 hides a process's environment, and whether a TCP
    connection to the runtime API opens (nothing is sent on it).

  Each step runs even when one before it failed, so the report has every errno. Each child has
  its steps' outcomes in order (`steps`), how it ended (`ended`), its stderr, and whether it was
  killed at the 10-second deadline (`timed_out`).

## Building

The builds run on the host with Docker, from this directory. Check Docker's disk first:

```sh
docker run --rm alpine:3.24.2 df -h /
./build                  # both forms for both architectures
./build zip arm64        # or one form for one architecture
```

`./build` builds on Amazon Linux 2023, the system of the `provided.al2023` runtime, so the binary
needs no newer glibc than Lambda has. The architecture that isn't the host's builds under
emulation, which takes several minutes. It writes:

- `out/containment-probe-arm64.zip` and `out/containment-probe-x86_64.zip`, each holding the
  binary as `bootstrap`;
- the images `containment-probe:arm64` and `containment-probe:x86_64`, each a single-platform image
  on `public.ecr.aws/lambda/provided:al2023`.

To run it once as a plain binary in ace-rs's dev container instead: `./run-local`. With
`./run-local --refused` it then runs the same binary in a container of the dev image under
`refuse-containment.json`, a seccomp profile that answers `EPERM` to
`prctl(PR_SET_NO_NEW_PRIVS)`, `seccomp` and the three Landlock calls: the refusal the third-party
reports describe. Its report shows how a refused step reads (*What to look for*).

To try an image's handler before deploying it, run it under the runtime interface emulator the base
image carries, and invoke it twice:

```sh
docker run -d --rm --name containment-probe-rie -p 127.0.0.1:19080:8080 \
    --entrypoint /usr/local/bin/aws-lambda-rie containment-probe:arm64 ./bootstrap
curl -s -XPOST http://127.0.0.1:19080/2015-03-31/functions/function/invocations -d '{}'
curl -s -XPOST http://127.0.0.1:19080/2015-03-31/functions/function/invocations -d '{}'
docker stop containment-probe-rie
```

## Running it on Lambda

The commands below make four functions, one per form and architecture, one execution role they
share, and one ECR repository for the images. Replace `<region>` and `<account-id>`; the names
are the probe's own and can be changed. Run them from this directory.

```sh
export AWS_REGION=<region>
ACCOUNT=<account-id>
ROLE=containment-probe-role
REPO_NAME=containment-probe
REPO=$ACCOUNT.dkr.ecr.$AWS_REGION.amazonaws.com/$REPO_NAME
```

### 1. The execution role

The role may only write the function's logs (the managed policy `AWSLambdaBasicExecutionRole`).

The user who deploys the functions may not be allowed to create IAM roles. Then someone with IAM
rights runs this step, and the deploying user needs `iam:PassRole` on the role, which
`create-function` checks; set `ROLE_ARN` to the role's ARN and go on from step 2.

```sh
aws iam create-role --role-name "$ROLE" \
    --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam attach-role-policy --role-name "$ROLE" \
    --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
ROLE_ARN=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text)
```

A new role takes a few seconds to reach Lambda. If `create-function` says the role can't be
assumed, wait ten seconds and run it again.

### 2. The zip functions

```sh
for arch in arm64 x86_64; do
    aws lambda create-function --function-name "containment-probe-zip-$arch" \
        --runtime provided.al2023 --handler bootstrap --architectures "$arch" \
        --zip-file "fileb://out/containment-probe-$arch.zip" \
        --role "$ROLE_ARN" --timeout 60 --memory-size 512
done
```

### 3. The image functions

```sh
aws ecr create-repository --repository-name "$REPO_NAME"
aws ecr get-login-password | docker login --username AWS --password-stdin "${REPO%%/*}"
for arch in arm64 x86_64; do
    docker tag "containment-probe:$arch" "$REPO:$arch"
    docker push "$REPO:$arch"
    aws lambda create-function --function-name "containment-probe-image-$arch" \
        --package-type Image --code "ImageUri=$REPO:$arch" --architectures "$arch" \
        --role "$ROLE_ARN" --timeout 60 --memory-size 512
done
```

Lambda takes neither a multi-platform image index nor buildx's attestation manifests, which is why
`./build` loads one platform with `--provenance=false --sbom=false`. If `create-function` says the
image's media type isn't supported, check that `docker buildx imagetools inspect "$REPO:$arch"`
shows one manifest and no index.

### 4. Invoking each twice

The loop names the four functions by brace expansion, which bash and zsh both do.

```sh
mkdir -p out/reports
for f in containment-probe-{zip,image}-{arm64,x86_64}; do
    aws lambda wait function-active-v2 --function-name "$f"
    for n in 1 2; do
        aws lambda invoke --function-name "$f" --payload '{}' \
            --cli-binary-format raw-in-base64-out "out/reports/$f-$n.json"
    done
done
```

Each `invoke` prints `"StatusCode": 200` and writes the report. A `FunctionError` in that output
means the handler itself failed; its log is in CloudWatch, in the log group `/aws/lambda/<function>`.

### 5. Reading the reports

A summary of each, one line per step:

```sh
for r in out/reports/*.json; do
    echo "== $r"
    jq -r '"kernel \(.environment.uname.release) \(.environment.arch), lsm \(.environment.lsm), landlock_abi \(.landlock_abi.detail // .landlock_abi.errno_name), warm: invocation \(.probe.invocations_in_this_process), marker found \(.environment.tmp.previous_marker.found)",
        "status \(.environment.status)",
        (.children | to_entries[] | "  \(.key): ended \(.value.ended)",
            (.value.steps[] | "    \(.step): ok=\(.outcome.ok) \(.outcome.errno_name // "")"))' "$r"
done
```

What to look for:

| Field | Containment works | What else it can say |
| --- | --- | --- |
| `steps` a.no_new_privs | `ok: true` | `EINVAL` or `EPERM`: Lambda refuses `no_new_privs`. Then b fails too (the Landlock library sets it as well), and c and d fail with `EACCES`, since seccomp needs `no_new_privs` or `CAP_SYS_ADMIN`; with `EPERM` where `seccomp` itself is refused, as under `--refused`. |
| `landlock_abi` | 4 or more | `ENOSYS` or `EOPNOTSUPP`: no Landlock in the kernel, or not enabled (`lsm` doesn't list `landlock`). `EPERM`: the call is refused, as under `--refused`. Below 4: too old for ace-pool, which needs ABI 4's TCP rules. |
| `steps` b.landlock | `ok: true`, `ruleset` `FullyEnforced` or `PartiallyEnforced` | `PartiallyEnforced` means a right newer than ABI 4 is missing, which ace-pool accepts. "fully incompatible access-rights": the library found no Landlock it could use, as under `--refused`, where the ABI query was refused. |
| `steps` b.landlock_check | `ok: true` (the open failed with `EACCES`) | `ok: false` with "opened": the ruleset didn't apply. |
| `steps` ended | `killed_by_sigsys: true`, with `c.execve` the last step | `exit_code` 0 with `c.execve_returned`: the filter didn't stop the exec. An `exec_was_not_stopped` step: the exec ran. |
| `listener` | `d.notification_received` and `d.exec_continued` both `ok: true` | `d.seccomp_new_listener` failed: the kernel or Lambda refuses a listener, which ace-pool's tool runner needs. `timed_out: true`: the notification never arrived. `d.notification_answered` with `ok: false`: the answer failed (a successful answer writes no line, since the exec ends the thread). |
| `contain` | `contain` `ok: true`, then ended `killed_by_sigsys: true` | The error names the step of `contain()` that failed, such as "setting no_new_privs". |
| `environment.status` | | `Seccomp: 2` with `Seccomp_filters` above 0: Lambda already filters the handler's calls. A child killed by SIGSYS before its `attempting` line was killed by that filter, not the probe's. |

In `remaining`, each step's `ok` says whether the call worked; a refusal reads `EPERM`. The ones a
containment would want: `e.fork_after_nproc_0` `ok: true` (the fork failed with `EAGAIN`),
`f.unshare_user` and `f.unshare_net_in_user` `ok: true`, `g.execve_denied` then `g.execve_returned`,
and `i.copy_reads_undumpable` with `exit_code` 0 (the environment was hidden).
`docs/measurements/lambda-containment.md` has what Lambda said.

Warm reuse: on the second invocation of a function, `invocations_in_this_process` 2 means the same
process served both, and `tmp.previous_marker.found: true` means /tmp kept the first one's file.
If both say a cold start, invoke again within a minute.

### 6. Deleting everything

```sh
for f in containment-probe-{zip,image}-{arm64,x86_64}; do
    aws lambda delete-function --function-name "$f"
    aws logs delete-log-group --log-group-name "/aws/lambda/$f"
done
aws ecr delete-repository --repository-name "$REPO_NAME" --force
aws iam detach-role-policy --role-name "$ROLE" \
    --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
aws iam delete-role --role-name "$ROLE"
docker image rm "$REPO:arm64" "$REPO:x86_64" containment-probe:arm64 containment-probe:x86_64
rm -r out
```

A log group exists only once its function has logged, so `delete-log-group` may say it isn't
found. The build's cache mounts stay in Docker's build cache until `docker builder prune` clears
them.
