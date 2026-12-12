"""Only the trusted host runner talks to Docker. Trial code sees a read-only checkout."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
TRIALS = Path("local/evals/worktrees")


def scope(root, rel):
    path = Path(rel)
    tree = root.resolve() / path
    if (path.is_absolute() or ".." in path.parts or path.parent != TRIALS
            or tree.resolve() != tree or not tree.is_dir() or "," in str(tree)):
        raise ValueError(f"Invalid trial path {rel}")
    return tree


def command(args):
    if args and args[0] in ("ace-layering", "ace-wall-clock"):
        return ["cargo", "run", "--locked", "-p", args[0], "--", *args[1:]]
    if len(args) >= 2 and args[0] == "cargo" and args[1] in (
        "fmt", "clippy", "check", "build", "test", "nextest", "sqlx"
    ):
        return args
    raise ValueError("Only Cargo checks and workspace checks are allowed")


def docker(*args):
    result = subprocess.run(["docker", *args], cwd=ROOT, text=True, capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError(f"Docker {args[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def preflight(benchmark=False):
    service = docker("compose", "ps", "-q", "dev")
    if not service:
        raise ValueError("Start dev before running Rust evals")
    config = json.loads(docker("inspect", "--format", "{{json .}}", service))
    state = config["State"]
    if not state["Running"] or state.get("Health", {}).get("Status", "healthy") != "healthy":
        raise ValueError("dev is not healthy")
    if benchmark:
        try:
            docker("exec", service, "test", "-x", "/usr/bin/time")
        except ValueError as exc:
            raise ValueError("Rebuild dev with GNU time before benchmarking") from exc
    return service, config


def reserve(service):
    # EOF releases the slot even if the runner dies. No trial input goes to dev.
    return ["docker", "exec", "-i", service, "sh", "/workspace/tools/dev-build-slot",
            "sh", "-ec", "echo ready; timeout 3600 cat >/dev/null"]


def launch(config, name, tree):
    mounts = []
    for mount in config["Mounts"]:
        dest = mount["Destination"]
        if dest in ("/usr/local/cargo/registry", "/usr/local/cargo/git") and mount["Type"] == "volume":
            mounts.extend(["--mount", f"type=volume,src={mount['Name']},dst={dest},readonly"])
    cap = config.get("HostConfig", {}).get("Memory") or 12 * 1024**3
    target = cap
    for item in config.get("Config", {}).get("Env", []):
        key, _, value = item.partition("=")
        if key == "ACE_RS_TARGET_CAP_GB" and value.isdecimal() and int(value):
            target = min(cap, int(value) * 1024**3)
    return [
        "run", "-d", "--rm", "--name", name, "--pull=never", "--network=none", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=1024", f"--memory={cap}",
        f"--memory-swap={cap}", "--log-driver=none", "--tmpfs", "/trial/target:size=128m",
        "--tmpfs", f"/tmp:exec,nosuid,nodev,size={target}",
        "--mount", f"type=bind,src={tree},dst=/trial,readonly", *mounts,
        "-w", "/trial", "-e", "CARGO_TARGET_DIR=/tmp/target", "-e", "CARGO_NET_OFFLINE=true",
        "-e", "SQLX_OFFLINE=true", "-e", "CI=true", "-e", "RUSTC_WRAPPER=", "-e", "HOME=/tmp",
        config["Image"], "sleep", "3500",
    ]


OUTPUT_LIMIT = 16 * 1024 * 1024


def check_abort(registry):
    if registry is not None and registry.aborted:
        raise InterruptedError("Trial interrupted")


def _ready(streams, deadline, registry):
    while True:
        check_abort(registry)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return []
        ready, _, _ = select.select(list(streams), [], [], min(remaining, 0.25))
        if ready:
            return ready


def bounded(args, timeout, registry=None):
    check_abort(registry)
    # Read both pipes incrementally. A noisy test can otherwise exhaust host memory.
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + timeout
    stdout, stderr = bytearray(), bytearray()
    streams = {proc.stdout: stdout, proc.stderr: stderr}
    try:
        while streams:
            ready = _ready(streams, deadline, registry)
            if not ready or time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(args[:3], timeout)
            for pipe in ready:
                data = os.read(pipe.fileno(), 65536)
                if not data:
                    del streams[pipe]
                else:
                    streams[pipe].extend(data)
                    if len(stdout) + len(stderr) > OUTPUT_LIMIT:
                        raise ValueError("Trial output exceeded the byte limit")
        while proc.poll() is None:
            check_abort(registry)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(args[:3], timeout)
            try:
                proc.wait(timeout=min(remaining, 0.25))
            except subprocess.TimeoutExpired:
                continue
        code = proc.returncode
        if code:
            detail = (stdout[-4096:] + stderr[-4096:]).decode(errors="replace")
            raise ValueError(f"Command exited {code}: {detail}")
        return stdout.decode(errors="replace")
    finally:
        proc.stdout.close()
        proc.stderr.close()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


class Trial:
    def __init__(self, name, registry=None):
        self.registry = registry
        self.name = name

    def run(self, args):
        return self.execute(command(args))

    def execute(self, args, timeout=600):
        return bounded(["docker", "exec", self.name, *args], timeout, self.registry)


@contextmanager
def sandbox(root, rel, registry=None):
    check_abort(registry)
    tree = scope(root, rel)
    # nextest writes its store under the workspace even when Cargo uses another target.
    if (tree / "target").is_symlink():
        raise ValueError("Invalid target mount")
    (tree / "target").mkdir(exist_ok=True)
    service, config = preflight()
    name = "ace-rs-eval-" + uuid.uuid4().hex
    check_abort(registry)
    holder = subprocess.Popen(reserve(service), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        if not _ready([holder.stdout], time.monotonic() + 1810, registry) or holder.stdout.readline() != b"ready\n":
            raise ValueError("Could not reserve a dev build slot")
        try:
            check_abort(registry)
            docker(*launch(config, name, tree))
            yield Trial(name, registry)
        finally:
            try:
                docker("rm", "-f", name)
            except (ValueError, subprocess.TimeoutExpired) as exc:
                print(f"Could not remove {name}: {exc}", file=sys.stderr)
    finally:
        holder.stdin.close()
        holder.stdout.close()
        try:
            holder.wait(timeout=10)
        except subprocess.TimeoutExpired:
            holder.kill()
            holder.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) < 4 or sys.argv[2] != "--":
        sys.exit("usage: trial_dev_exec.py local/evals/worktrees/TRIAL -- COMMAND ...")
    try:
        command(sys.argv[3:])
        with sandbox(ROOT, sys.argv[1]) as trial:
            print(trial.run(sys.argv[3:]))
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        sys.exit(str(exc))
