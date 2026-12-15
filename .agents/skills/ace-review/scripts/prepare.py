#!/usr/bin/env python3
"""Collect everything /ace-review needs about one repo's change into a bundle directory.

    prepare.py --list
    prepare.py [--repo PATH] [--base REF | --range A..B] [--full] [--coverage]
               [--exec PREFIX] [--state-dir DIR]
    prepare.py --check [--repo PATH] [--base REF | --range A..B]

--check is for the author, before asking for a review: it prints what the mechanical
checks below find in the lines the change adds, each with the fix it expects, writes
no bundle, and exits 1 when it finds anything, or 2 when the wall-clock check couldn't
run (it says why), since its leads are then missing.

The repo is ace-rs, or a site's own Cargo workspace that depends on ace-rs's crates by
git tag. Plain git and the standard library only: this runs on the host with python3,
not in the dev container. Every review of a branch is a round, in its own bundle
directory <state-dir>/<repo>-<branch>/round-<N>/ (state-dir defaults to local/ace-review
in the ace-rs checkout this script is in). A round counts as finished once findings.py
has written its summary.json; an unfinished one is redone in place. The bundle gets:

    target.json        repo, kind, base, merge-base, head, round, delta, rule changes and
                       the test scope; printed on stdout as well
    diff.patch         the full diff from the merge-base, including uncommitted and
                       untracked work when reviewing the checked-out branch
    stat.txt           git diff --stat
    files.txt          changed files, one per line, "<status>\t<path relative to repo>"
    log.txt            commit subjects and bodies in the range
    checks.sh          the checks to run, in the repo's dev container: fmt, clippy, the
                       tests of the packages in scope, the doctests, the wall-clock check (over
                       the tree in ace-rs, over the changed Rust files in a site), the sqlx check and the layering check when the change can
                       affect them, and with --coverage an instrumented run of the same tests;
                       each step's output and "exit[<step>]=<code>" go to stdout (run it as
                       sh checks.sh > checks.txt)
    rules/AGENTS.md    ace-rs's AGENTS.md from the base, which the change is judged by (for a
                       site workspace, from the ace-rs tag it pins where this checkout has it;
                       rules/repo-AGENTS.md is then the site's own, from its base)
    rule-changes.patch what the change does to the AGENTS.md rule sections, to the skill
                       itself or to the wall-clock check (crates/ace-wall-clock), when it does
                       anything
    related-docs.txt   lines of the repo's Markdown, at the base, that name a file the change
                       touches, when any do
    leads.json         added lines that match a mechanical check (the wall-clock check's by
                       running ace-wall-clock in ace-rs's dev container; target.json's
                       wall_clock_leads is "ok", or "missing: <why>" with its whole stderr in
                       wall-clock-stderr.txt when it printed any), functions the change adds
                       that repeat another function's body, and doc lines that name a path,
                       item, variable or YAML key the change removes
    previous.json      round 2 on: every finding of earlier rounds and its status, one of
                       open (the lead's act on), fixed, dismissed (by the user's answer) or
                       seen (consider, noted and pre-existing findings, never rechecked)
    delta.patch        round 2 on, when the merge-base hasn't moved: what changed since the
                       last finished round (delta-files.txt lists the files)
"""

import argparse
import codecs
import datetime
import difflib
import fnmatch
import functools
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = ".agents/skills/ace-review"
# what the review is judged by besides AGENTS.md: the skill, and the wall-clock check whose hits are
# its leads and whose rules AGENTS.md's Time states
RULE_DIRS = (SKILL_DIR + "/", "crates/ace-wall-clock/")
# the file a repo's rules are in: AGENTS.md, or CLAUDE.md in a repo that has no AGENTS.md. Where
# both exist CLAUDE.md is the one-line @AGENTS.md import.
RULES_FILES = ("AGENTS.md", "CLAUDE.md")
# the AGENTS.md sections that state rules rather than facts about the code
RULE_SECTIONS = ("## Engineering values", "## Conventions")
DIFF_FLAGS = ["--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/", "-M"]
DISMISSING_ANSWERS = {"wrong", "intentional", "didn't matter"}
STALE_HITS_PER_REF = 10
RELATED_DOC_HITS = 5
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
# a change here can change how every crate builds, so the whole workspace is tested
WORKSPACE_FILES = {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "rust-toolchain", "sqlx.toml"}
WORKSPACE_DIRS = (".cargo/", ".config/", "vendor/")
# past this share of the workspace's packages, -p lists cost more to read than --workspace saves
WORKSPACE_SHARE = 0.6
MIGRATION = re.compile(r"(^|/)migrations/(\d+)_[^/]+\.sql$")
COVERAGE_MIN_FREE_GB = 35
BUILD_LOCK_PATH = "/workspace/target/.ace-build.lock"
WALL_CLOCK_LOCK_PATH = "/workspace/target/.ace-wall-clock.lock"
WALL_CLOCK_TARGET_DIR = "/workspace/target/ace-wall-clock"
BUILD_LOCK_TIMEOUT = 1800
# a shorter function is a copy by coincidence more often than by pasting
COPY_MIN_STATEMENTS = 3
COPY_ANCHOR_MIN = 25
# Markdown that records history (a measurement's command as it was run) or is data, not instructions
DOC_SKIP = (
    "tests/",
    "samples/",
    "vendor/",
    "docs/measurements/",
    "tools/ace3/dumps/",
    "tools/ace3/trees/",
    "tools/evals/cases/",
    "tools/evals/fixtures/",
)
# crates whose prints are a command's output, not a log line
CLI_CRATES = {"ace-app"}

# what --check tells the author to do about each kind of lead
CHECK_FIXES = {
    "unbounded-wait": "bound it with tokio::time::timeout, or say in a comment on the line above what bounds it",
    "no-timeout": "give the connection a timeout (ace-sdk's HttpClient has one), or bound the call with tokio::time::timeout",
    "app-clock": "compare with the database's now() in the SQL instead of binding the application's clock",
    "edited-migration": "leave the applied migration as it was and put the change in a new numbered migration: sqlx refuses a migration whose checksum changed",
    "migration-order": "number the new migration after the highest one on the base branch, with no number used twice",
    "blocking-migration": "keep it short on a live table: SET LOCAL lock_timeout so it fails rather than holding writes, batch a data change, or build the index CONCURRENTLY in a migration of its own that starts with -- no-transaction",
    "print-in-library": "log it with tracing, with its identifiers as fields; a print before tracing is set up says so in a comment",
    "dbg": "remove the dbg!",
    "error-without-chain": "log an anyhow error with {e:#}, which prints its whole chain; {e} prints only the outermost message",
    "error-hides-source": "name the source in the message ({0}, {source}) or use #[error(transparent)], so a log of {e} keeps the chain",
    "bare-error-log": "pass searchable tracing fields (for example root_id = %id, error = %e) before the message, or note in a comment when an enclosing span already carries the identifiers",
    "dropped-error": "handle or log the error, or say in a comment why dropping it is right",
    "sleep-in-test": "wait for the state the test needs (a row, a count, a log record) with a deadline, not for time to pass",
    "pg-sleep-in-test": "block on a real lock or deterministic state instead of pg_sleep in a test, or explain in a comment why it is required",
    "all-threads-log-capture": "prefer LogCapture::current_thread() / capture_logs so shared-process tests do not cross-talk; if a spawned task logs on another thread, filter by a unique token on one line and explain why in a comment",
    "unbounded-test-accept": "bound test server accept() with tokio::time::timeout or tokio::select! against a cancel signal, or say in a comment what bounds it",
    "wall-clock-assert": "assert on the state, not on how long it took, or let the bound allow for the time the test measured (AGENTS.md, Testing, Time); a bound kept as a hang guard, or tied to a mechanism's interval, says why in a // hang guard: <why> comment on it or above it",
    "ignore-without-reason": "give the reason: #[ignore = \"why\"]",
    "undeclared-test-file": "declare it in tests/main.rs (mod <name>;), or it is never built",
    "offset-paging": "page by keyset along an index, with a bounded page size (ace-service's detection_points.rs and page_limit)",
    "query-in-loop": "one query for the whole set: bind an array with = ANY($1), or join",
    "todo": "write the code, or return an error saying it isn't supported",
    "sql-format": "bind values as $n parameters; build in only identifiers from a fixed list, with a comment saying so",
    "shell-command": "run the program directly with an argument list, not through a shell",
    "sqlx-data": "run `cargo sqlx migrate run && cargo sqlx prepare --workspace` in the dev container and commit .sqlx/",
    "copied-function": "call or move the existing function instead of copying it",
    "stale-reference": "update the doc line that still names what the change removes",
}


def git(repo: str, *args: str, check: bool = True) -> str:
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, errors="replace")
    if check and result.returncode != 0:
        sys.exit(f"git {' '.join(args)} failed in {repo}: {result.stderr.strip()}")
    return result.stdout


def show(repo: str, rev: str, path: str) -> str | None:
    """A file's content at a revision, or None where it doesn't exist there."""
    result = subprocess.run(["git", "-C", repo, "show", f"{rev}:{path}"], capture_output=True, text=True, errors="replace")
    return result.stdout if result.returncode == 0 else None


def read_file(path: str) -> str | None:
    """A file's content on disk, or None where there is no file."""
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fp:
        return fp.read()


def load_json(path: str, default):
    if not os.path.exists(path):
        return default
    with open(path) as fp:
        return json.load(fp)


def toplevel(path: str) -> str:
    return git(path, "rev-parse", "--show-toplevel").strip()


def ace_rs_checkout() -> str:
    """The ace-rs checkout this script runs from, whose local/ holds the rounds."""
    return toplevel(HERE)


def detect_base(repo: str) -> str | None:
    head = git(repo, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD", check=False).strip()
    if head:
        return head.removeprefix("refs/remotes/")
    for ref in ("origin/main", "main", "origin/master", "master"):
        if git(repo, "rev-parse", "--verify", "--quiet", ref, check=False).strip():
            return ref
    return None


def list_repos() -> None:
    """The ace-rs checkout and its worktrees, with what each has to review."""
    main = ace_rs_checkout()
    seen = []
    for line in git(main, "worktree", "list", "--porcelain").splitlines():
        if line.startswith("worktree "):
            seen.append(line.removeprefix("worktree "))
    for repo in seen or [main]:
        if not os.path.isdir(repo):
            continue
        base = detect_base(repo)
        branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
        dirty = len(git(repo, "status", "--porcelain").splitlines())
        ahead = git(repo, "rev-list", "--count", f"{base}..HEAD", check=False).strip() if base else "?"
        print(f"{repo}\tbranch={branch}\tbase={base}\tahead={ahead}\tuncommitted={dirty}")
    print("A site's workspace is a repo of its own: pass it with --repo.")


# --- the workspace ----------------------------------------------------------------------


def parse_toml(text: str | None) -> dict:
    try:
        return tomllib.loads(text or "")
    except tomllib.TOMLDecodeError:
        return {}


def dependency_tables(manifest: dict):
    """Every dependency table of a manifest: normal, dev, build, and each target's."""
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        yield manifest.get(key, {})
    for target in manifest.get("target", {}).values():
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield target.get(key, {})


def workspace(tree_files: list[str], head_text) -> dict:
    """The workspace's packages: name, directory, whether it has a library, and the workspace
    packages each depends on by path."""
    root = parse_toml(head_text("Cargo.toml"))
    members = root.get("workspace", {}).get("members", [])
    excluded = root.get("workspace", {}).get("exclude", [])
    manifests = [p for p in tree_files if p.endswith("/Cargo.toml") or p == "Cargo.toml"]
    dirs = []
    for path in manifests:
        directory = os.path.dirname(path)
        if any(fnmatch.fnmatch(directory, m) for m in members) and not any(fnmatch.fnmatch(directory, e) for e in excluded):
            dirs.append(directory)
    if not dirs and "package" in root:
        dirs = [""]
    workspace_paths = {name: spec.get("path") for name, spec in root.get("workspace", {}).get("dependencies", {}).items()
                       if isinstance(spec, dict) and spec.get("path")}
    packages = {}
    for directory in dirs:
        manifest = parse_toml(head_text(os.path.join(directory, "Cargo.toml")))
        name = manifest.get("package", {}).get("name")
        if not name:
            continue
        deps = set()
        for table in dependency_tables(manifest):
            for dep, spec in table.items():
                if not isinstance(spec, dict):
                    continue
                real = spec.get("package", dep)
                if spec.get("path"):
                    deps.add(os.path.normpath(os.path.join(directory, spec["path"])))
                elif spec.get("workspace") and workspace_paths.get(real):
                    deps.add(os.path.normpath(workspace_paths[real]))
        has_lib = "lib" in manifest or os.path.join(directory, "src/lib.rs").lstrip("/") in tree_files
        packages[directory] = {"name": name, "dir": directory, "lib": has_lib, "deps": deps}
    for package in packages.values():
        package["deps"] = {packages[d]["name"] for d in package["deps"] if d in packages}
    return {p["name"]: p for p in packages.values()}


def owner(path: str, packages: dict) -> str | None:
    """The package whose directory holds path, the deepest one."""
    best = None
    for package in packages.values():
        directory = package["dir"]
        if (not directory or path.startswith(directory + "/")) and (best is None or len(directory) > len(packages[best]["dir"])):
            best = package["name"]
    return best


def test_scope(changed: list[tuple[str, str, str]], packages: dict) -> dict:
    """Which packages' tests the change needs: the ones it changes, and every package that depends
    on one whose code it changes (a change to a package's tests/, benches/ or examples/ reaches no
    other package), or the whole workspace when it changes how everything builds."""
    paths = {p for _, old, new in changed for p in (old, new)}
    shared = sorted(p for p in paths if p in WORKSPACE_FILES or p.startswith(WORKSPACE_DIRS))
    outside = sorted(p for p in paths if owner(p, packages) is None and not p.endswith(".md") and p not in shared)
    if shared:
        return {"workspace": True, "packages": sorted(packages), "changed": [], "outside": outside,
                "reason": f"it changes {', '.join(shared[:3])}, which every package builds with"}
    direct, reaching = set(), set()
    for path in paths:
        if name := owner(path, packages):
            direct.add(name)
            inner = path[len(packages[name]["dir"]):].lstrip("/")
            if not inner.startswith(("tests/", "benches/", "examples/")):
                reaching.add(name)
    if not direct:
        return {"workspace": False, "packages": [], "changed": [], "outside": outside, "reason": "it changes no package"}
    dependents: dict[str, set[str]] = {name: set() for name in packages}
    for package in packages.values():
        for dep in package["deps"]:
            dependents[dep].add(package["name"])
    selected, stack = set(direct), list(reaching)
    while stack:
        for user in dependents.get(stack.pop(), ()):
            if user not in selected:
                selected.add(user)
                stack.append(user)
    changed_list = sorted(direct)
    if len(selected) > len(direct) and len(selected) > WORKSPACE_SHARE * len(packages):
        return {"workspace": True, "packages": sorted(selected), "changed": changed_list, "outside": outside,
                "reason": f"{len(selected)} of the workspace's {len(packages)} packages are the changed ones or depend on them"}
    if len(selected) > len(direct):
        reason = f"the changed packages and the {len(selected) - len(direct)} that depend on them"
    elif reaching:
        reason = "the changed packages; nothing depends on them"
    else:
        reason = "the changed packages; the change is in their tests only"
    return {"workspace": False, "packages": sorted(selected), "changed": changed_list, "outside": outside, "reason": reason}


def coverage_skips(repo: str) -> list[str]:
    """The tests make coverage skips (its COVERAGE_SKIP), which can't pass instrumented."""
    text = read_file(os.path.join(repo, "Makefile")) or ""
    match = re.search(r"^COVERAGE_SKIP\s*:?=((?:.*\\\n)*.*)$", text, re.MULTILINE)
    return match.group(1).replace("\\\n", " ").split() if match else []


def dev_exec(repo: str) -> str | None:
    """How to run a command in the repo's dev container, when its Compose file has a dev service."""
    for name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
        if re.search(r"(?m)^  dev:\s*$", read_file(os.path.join(repo, name)) or ""):
            return "docker compose exec -T -e CI=true dev"
    return None


def strip_exec_lock(exec_prefix: str) -> str:
    """Remove a trailing `flock [-w N] <lockfile>` or `sh /workspace/tools/dev-build-slot`
    from an exec prefix when wrapping a multi-step shell."""
    parts = shlex.split(exec_prefix)
    for i, tok in enumerate(parts):
        if tok == "flock":
            return " ".join(shlex.quote(p) for p in parts[:i])
        if tok == "sh" and i + 1 < len(parts) and parts[i + 1].endswith("/tools/dev-build-slot"):
            return " ".join(shlex.quote(p) for p in parts[:i])
        if tok.endswith("/tools/dev-build-slot"):
            return " ".join(shlex.quote(p) for p in parts[:i])
    return exec_prefix


def wall_clock_step_inner(repo: str, packages: dict, rust_files: list[str]) -> str:
    """The wall-clock step command to run inside the dev container."""
    if "ace-wall-clock" in packages:
        return "step wall-clock cargo run --locked --quiet -p ace-wall-clock"
    if not rust_files:
        return "echo '== wall-clock: no Rust file changed'; echo 'exit[wall-clock]=0'"
    makefile = read_file(os.path.join(repo, "Makefile")) or ""
    mount = re.search(r"(?m)^\t.*?(/[^\s$()]+)/tools/quick\b", makefile)
    if not mount:
        return ("echo \"exit[wall-clock]=2: the Makefile runs no <ace-rs checkout>/tools/quick, so where the "
                "dev container mounts ace-rs isn't known; run ace-wall-clock over the changed files by hand\"")
    ace_rs = mount.group(1)
    files = " ".join(shlex.quote(f) for f in rust_files)
    return (f"# a site's workspace: the change's Rust files only, as its make quick checks them\n"
            f"step wall-clock sh -c 'cargo run --locked --quiet --manifest-path {shlex.quote(ace_rs + '/Cargo.toml')} "
            f"-p ace-wall-clock --target-dir \"${{CARGO_TARGET_DIR:-target}}/ace-wall-clock\" -- {files}'")


def check_commands(checks: list[dict], changed: list[str], deleted: list[str] | None = None) -> list[dict]:
    """A site's `.factory/config.toml` checks as commands. `{changed}` becomes the changed files
    that still exist and `{deleted}` the ones a change removed (a rename's old path included), each
    narrowed to what the check's `paths` patterns match. A check whose patterns match none of the
    files it asks for (deleted ones only when its command has `{deleted}`) is skipped."""
    def matching(files: list[str], check: dict) -> list[str]:
        return [f for f in files if any(fnmatch.fnmatch(f, p) for p in check["paths"])] if check.get("paths") else files

    planned = []
    for check in checks:
        files = matching(changed, check)
        gone = matching(deleted or [], check) if "{deleted}" in check["command"] else []
        if check.get("paths") and not files and not gone:
            planned.append({"name": check["name"], "skipped": "it changes none of " + ", ".join(check["paths"])})
            continue
        command = check["command"].replace("{changed}", " ".join(shlex.quote(f) for f in files))
        planned.append({"name": check["name"], "command": command.replace("{deleted}", " ".join(shlex.quote(f) for f in gone))})
    return planned


def site_check_steps(repo: str, changed_files: list[str], deleted_files: list[str]) -> list[str]:
    """The steps of a repo with no Cargo workspace (a site's Terraform, say): its own
    `.factory/config.toml` checks, since the cargo steps have nothing to run on."""
    try:
        config = tomllib.loads(read_file(os.path.join(repo, ".factory", "config.toml")) or "")
    except tomllib.TOMLDecodeError as e:
        return ["echo '== checks: .factory/config.toml'",
                f"echo {shlex.quote(f'exit[checks]=2: .factory/config.toml does not parse: {e}')}"]
    checks = config.get("check", [])
    if not checks:
        return ["echo '== checks: none'",
                "echo 'exit[checks]=2: no Cargo.toml and no [[check]] in .factory/config.toml'"]
    steps = []
    for check in check_commands(checks, changed_files, deleted_files):
        if "skipped" in check:
            note = f"== {check['name']}: skipped, {check['skipped']}"
            steps.append(f"echo {shlex.quote(note)}")
        else:
            steps.append(f"step {shlex.quote(check['name'])} sh -c {shlex.quote(check['command'])}")
    if not any(step.startswith("step ") for step in steps):
        # checks_text_passed wants at least one exit line, and skipping every check is a pass
        steps.append("echo 'exit[checks]=0: every check skipped'")
    return steps


def checks_script(repo: str, out: str, number: int, exec_prefix: str, scope: dict, packages: dict,
                  sql: bool, manifests: bool, coverage: bool, rust_files: list[str],
                  changed_files: list[str] | None = None, deleted_files: list[str] | None = None) -> str:
    """The checks, as a POSIX sh script run on the host from anywhere. A repo with no Cargo
    workspace runs its `.factory/config.toml` checks over `changed_files` and `deleted_files`
    instead of cargo's.

    Acquires one bounded flock on ${CARGO_TARGET_DIR:-/workspace/target}/.ace-build.lock for
    the entire container check sequence so concurrent worktrees serialize cleanly without
    interleaving Cargo builds or overwriting target artifacts mid-check.
    """
    q = shlex.quote
    base_run = strip_exec_lock(exec_prefix)
    args = ["--workspace"] if scope["workspace"] else [a for name in scope["packages"] for a in ("-p", name)]
    doc_args = ["--workspace"] if scope["workspace"] else [a for name in scope["packages"] if packages[name]["lib"] for a in ("-p", name)]

    use_slot_helper = os.path.isfile(os.path.join(repo, "tools", "dev-build-slot"))
    inner = [
        'step() { name=$1; shift; echo "== $name: $*"; "$@"; echo "exit[$name]=$?"; }',
        'if [ -z "${ACE_RS_BUILD_SLOT_LOCKED:-}" ] && command -v flock >/dev/null 2>&1; then',
        '  LOCK="${CARGO_TARGET_DIR:-/workspace/target}/.ace-build.lock"',
        f'  TIMEOUT="${{ACE_RS_BUILD_LOCK_TIMEOUT:-{BUILD_LOCK_TIMEOUT}}}"',
        '  mkdir -p "$(dirname "$LOCK")"',
        '  exec 9>"$LOCK"',
        '  if ! flock -n 9; then',
        '    echo "== build-lock: waiting up to ${TIMEOUT}s for $LOCK" >&2',
        '    flock -w "$TIMEOUT" 9 || { echo "exit[build-lock]=124: timed out waiting for $LOCK"; exit 124; }',
        '  fi',
        'fi',
    ]
    cargo = os.path.isfile(os.path.join(repo, "Cargo.toml"))
    if not cargo:
        inner += site_check_steps(repo, changed_files or [], deleted_files or [])
    else:
        inner += [
            'step disk sh -c \'df -h "${CARGO_TARGET_DIR:-target}"\'',
            'step fmt cargo fmt --all --check',
        ]
        if args:
            inner.append(f"step clippy cargo clippy --locked --all-targets {' '.join(args)} -- -D warnings")
            inner.append(f"step nextest cargo nextest run --locked --no-fail-fast {' '.join(args)}")
            if doc_args:
                inner.append(f"step doctests cargo test --doc --locked {' '.join(doc_args)}")
        inner.append(wall_clock_step_inner(repo, packages, rust_files))
        if sql:
            if os.path.exists(os.path.join(repo, "tools", "sqlx-check")):
                inner.append("step sqlx tools/sqlx-check")
            else:
                inner.append("step sqlx sh -c 'cargo sqlx migrate run && cargo sqlx prepare --workspace --check'")
        if manifests and "ace-layering" in packages:
            inner.append("step layering cargo run --locked --quiet -p ace-layering")

    shell_entry = f"{base_run} sh /workspace/tools/dev-build-slot sh -s" if use_slot_helper else f"{base_run} sh -s"
    lines = [
        "#!/bin/sh",
        f"# The checks of /ace-review round {number}, written by prepare.py. Run as: sh checks.sh > checks.txt 2>&1",
        "# Each step prints its command, its output and exit[<step>]=<code>; a failed step doesn't stop the rest.",
        f"cd {q(repo)} || exit 2",
        f"if ! {base_run} true; then echo 'exit[container]=1: the dev container is not running (make up)'; exit 3; fi",
        f"{shell_entry} <<'ACE_CHECKS_EOF'",
        *inner,
        "ACE_CHECKS_EOF",
        'slot_rc=$?',
        'if [ "$slot_rc" -eq 124 ]; then echo "exit[build-lock]=124"; fi',
    ]
    if coverage and cargo and args:
        skips = " ".join(f"--skip {q(t)}" for t in coverage_skips(repo))
        lcov = os.path.join(out, "coverage.lcov")
        # as make coverage builds it: no sccache, which can't cache instrumented builds, and no debug info
        cov_run = base_run.replace(" exec -T ", " exec -T -e RUSTC_WRAPPER= -e CARGO_PROFILE_DEV_DEBUG=false ", 1)
        lines += [
            'step() { name=$1; shift; echo "== $name: $*"; "$@"; echo "exit[$name]=$?"; }',
            f"free=$({base_run} sh -c 'df -Pk \"${{CARGO_TARGET_DIR:-target}}\"' | awk 'NR==2 {{print int($4 / 1048576)}}')",
            f"if [ \"${{free:-0}}\" -lt {COVERAGE_MIN_FREE_GB} ]; then",
            f"  echo \"exit[coverage]=2: Docker has ${{free}} GB free; coverage needs {COVERAGE_MIN_FREE_GB} GB\"",
            "else",
            f"  step coverage {cov_run} flock -w {BUILD_LOCK_TIMEOUT} {BUILD_LOCK_PATH} cargo llvm-cov --locked --no-fail-fast --no-report {' '.join(args)} -- {skips}".rstrip(" -"),
            f"  {cov_run} flock -w {BUILD_LOCK_TIMEOUT} {BUILD_LOCK_PATH} cargo llvm-cov report --lcov > {q(lcov)}; echo \"exit[coverage-report]=$?\"",
            f"  {cov_run} flock -w {BUILD_LOCK_TIMEOUT} {BUILD_LOCK_PATH} cargo llvm-cov clean --workspace",
            "fi",
        ]
    lines.append("echo '== done'")
    return "\n".join(lines) + "\n"


# --- rounds ---------------------------------------------------------------------------


def snapshot_tree(repo: str) -> str:
    """The tree object of the working tree as it is now, untracked files included.

    Built in a copy of the index, so the real one is untouched. The objects it writes are
    unreferenced, and when git gc prunes one, a later round only loses its delta.
    """
    index = os.path.join(repo, git(repo, "rev-parse", "--git-path", "index").strip())
    with tempfile.TemporaryDirectory() as tmp:
        tmp_index = os.path.join(tmp, "index")
        if os.path.exists(index):
            # the copy keeps the stat cache, so only files that changed are hashed. It must
            # keep the index's mtime too: git rehashes an entry written in the same second
            # as the index ("racily clean") only when the index looks that old
            shutil.copy2(index, tmp_index)
        env = {**os.environ, "GIT_INDEX_FILE": tmp_index}
        for args in (["add", "-A"], ["write-tree"]):
            result = subprocess.run(["git", "-C", repo, *args], env=env, capture_output=True, text=True)
            if result.returncode != 0:
                sys.exit(f"git {' '.join(args)} failed in {repo}: {result.stderr.strip()}")
        return result.stdout.strip()


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")


def round_dirs(state: str) -> list[tuple[int, str]]:
    found = []
    if os.path.isdir(state):
        for name in os.listdir(state):
            match = re.fullmatch(r"round-(\d+)", name)
            if match:
                found.append((int(match.group(1)), os.path.join(state, name)))
    return sorted(found)


def finished(round_dir: str) -> bool:
    return os.path.exists(os.path.join(round_dir, "summary.json"))


def next_round(state: str, *, resume: bool = False, tree: str | None = None,
               merge_base: str | None = None, force_full: bool = False) -> tuple[int, str, str | None, bool]:
    """The new round's number, bundle directory, last finished round's path, and whether an
    unfinished round was resumed in place."""
    rounds = round_dirs(state)
    done = [path for _, path in rounds if finished(path)]
    if rounds and not finished(rounds[-1][1]):
        number, bundle = rounds[-1]
        if resume and not force_full and tree and merge_base:
            prev_target = load_json(os.path.join(bundle, "target.json"), {})
            if prev_target.get("tree") == tree and prev_target.get("merge_base") == merge_base:
                return number, bundle, done[-1] if done else None, True
        shutil.rmtree(bundle)
    else:
        number = rounds[-1][0] + 1 if rounds else 1
        bundle = os.path.join(state, f"round-{number}")
    os.makedirs(bundle)
    return number, bundle, done[-1] if done else None, False


def build_previous(state: str) -> tuple[list[dict], dict[str, str], list[dict]]:
    """Every finding of the finished rounds with its status, the user's decision on each
    rule-change digest, and the number of new findings per round."""
    ledger: dict[str, dict] = {}
    rule_answers: dict[str, str] = {}
    history = []
    for number, path in round_dirs(state):
        if not finished(path):
            continue
        counts = {"round": number, "blocker": 0, "fix-first": 0, "nit": 0}
        for finding in load_json(os.path.join(path, "verified.json"), []):
            blocking = finding.get("origin") == "new" and finding.get("bucket") == "act on"
            ledger[finding["id"]] = {**finding, "round": number, "status": "open" if blocking else "seen"}
            if finding.get("origin") == "new" and finding.get("severity") in counts:
                counts[finding["severity"]] += 1
        for carried in load_json(os.path.join(path, "carried.json"), []):
            entry = ledger.get(carried.get("id"))
            if entry and entry["status"] in ("open", "fixed"):
                entry["status"] = carried["status"]
        for answer in load_json(os.path.join(path, "answers.json"), []):
            if answer["id"] == "rules":
                rule_answers[answer["digest"]] = answer["answer"]
            elif answer["id"] in ledger:
                entry = ledger[answer["id"]]
                entry["answer"] = answer["answer"]
                if answer.get("note"):
                    entry["answer_note"] = answer["note"]
                if answer["answer"] in DISMISSING_ANSWERS:
                    entry["status"] = "dismissed"
        history.append(counts)
    return list(ledger.values()), rule_answers, history


# --- rules ----------------------------------------------------------------------------


def section(text: str | None, heading: str) -> str:
    """One '## ' section of a Markdown file, heading included, or '' if it has none."""
    out, inside = [], False
    for line in (text or "").splitlines(keepends=True):
        if line.startswith("## "):
            inside = line.rstrip() == heading
        if inside:
            out.append(line)
    return "".join(out)


def read_rules(read) -> tuple[str, str | None]:
    """The name and text of the rules file that read(path) finds first; (AGENTS.md, None) if none."""
    for name in RULES_FILES:
        text = read(name)
        if text is not None:
            return name, text
    return RULES_FILES[0], None


def pinned_tags(tree_files: list[str], head_text) -> list[str]:
    """The ace-rs tags a site workspace's manifests pin, newest-looking last."""
    tags = set()
    for path in tree_files:
        if path == "Cargo.toml" or path.endswith("/Cargo.toml"):
            for match in re.finditer(r'git\s*=\s*"[^"]*ace-rs[^"]*"[^}\n]*?tag\s*=\s*"([^"]+)"', head_text(path) or ""):
                tags.add(match.group(1))
    return sorted(tags)


def snapshot_rules(ace_rs: str, repo: str, kind: str, rules_rev: str | None, out: str, tags: list[str],
                   accepted: str | None = None) -> dict[str, str]:
    """Write the AGENTS.md files the change is judged by into out/rules/.

    ace-rs's copy comes from the base for a change to ace-rs, so a change that edits it isn't
    judged by its own edit until the user accepts it: then `accepted` is the edited copy. For
    a site, ace-rs's copy comes from the tag the site pins, where this checkout has it, and the
    site's own from its base. The skill's files are used from the working tree: they have to
    match the SKILL.md that is running, so rule_changes() reports a change to them instead.
    """
    rules = os.path.join(out, "rules")
    os.makedirs(rules, exist_ok=True)
    sources = {}
    if kind == "ace-rs":
        if accepted is not None:
            text, origin = accepted, "working tree (rule changes accepted)"
        else:
            text = read_rules(lambda path: show(repo, rules_rev, path))[1] if rules_rev else None
            origin = rules_rev
            if text is None:
                # a base from before the rules were written down: the checkout's are all there are
                text = read_rules(lambda path: read_file(os.path.join(ace_rs, path)))[1]
                origin = f"working tree of {ace_rs} ({rules_rev} has no AGENTS.md)" if text is not None else None
    else:
        text, origin = None, None
        for tag in reversed(tags):
            text = show(ace_rs, tag, "AGENTS.md")
            if text is not None:
                origin = f"ace-rs {tag}"
                break
        if text is None:
            base = detect_base(ace_rs)
            text = show(ace_rs, base, "AGENTS.md") if base else None
            origin = f"ace-rs {base} (the pinned tag isn't in this checkout)" if text is not None else None
        if text is None:
            text = read_file(os.path.join(ace_rs, "AGENTS.md"))
            origin = f"working tree of {ace_rs} (neither the pinned tag nor the base has AGENTS.md)" if text is not None else None
        site_text = accepted if accepted is not None else (
            read_rules(lambda path: show(repo, rules_rev, path))[1] if rules_rev else None)
        if site_text is not None:
            with open(os.path.join(rules, "repo-AGENTS.md"), "w") as fp:
                fp.write(site_text)
            sources["repo-AGENTS.md"] = "working tree (rule changes accepted)" if accepted is not None else rules_rev
    if text is not None:
        with open(os.path.join(rules, "AGENTS.md"), "w") as fp:
            fp.write(text)
        sources["AGENTS.md"] = origin
    return sources


def unified(path: str, before: str | None, after: str | None) -> list[str]:
    lines = difflib.unified_diff((before or "").splitlines(keepends=True), (after or "").splitlines(keepends=True), f"a/{path}", f"b/{path}")
    return [line if line.endswith("\n") else line + "\n" for line in lines]


def rule_changes(repo: str, kind: str, merge_base: str, changed_paths: set[str], head_text) -> tuple[list[str], str]:
    """What the change does to the rules it is reviewed by: a name per change, and a patch."""
    names, patch = [], []
    if changed_paths & set(RULES_FILES):
        before = read_rules(lambda path: show(repo, merge_base, path))[1]
        name, after = read_rules(head_text)
        # a site's rules file has no known rule sections, so all of it counts
        for heading in RULE_SECTIONS if kind == "ace-rs" else (None,):
            old = section(before, heading) if heading else before
            new = section(after, heading) if heading else after
            if (old or "") != (new or ""):
                names.append(f"{name} § {heading.removeprefix('## ')}" if heading else name)
                patch.extend(unified(name, old, new))
    if kind == "ace-rs":
        for path in sorted(p for p in changed_paths if p.startswith(RULE_DIRS)):
            names.append(path)
            patch.extend(unified(path, show(repo, merge_base, path), head_text(path)))
    return names, "".join(patch)


def related_docs(repo: str, rev: str, changed_paths: set[str]) -> str:
    """Lines of the base's Markdown that name a changed file, a few per file."""
    out = []
    for path in sorted(changed_paths):
        if path.endswith(".md") or "/" not in path:
            continue
        found = git(repo, "grep", "-n", "-F", "-e", path, rev, "--", "*.md", check=False).splitlines()
        found = [line.removeprefix(f"{rev}:") for line in found if not line.removeprefix(f"{rev}:").startswith(DOC_SKIP)]
        out += [f"{path}\t{line[:240]}" for line in found[:RELATED_DOC_HITS]]
    return "".join(line + "\n" for line in out)


# --- reading Rust ---------------------------------------------------------------------

RAW_STRING = re.compile(r'(?:b|c)?r(#*)"')
# a run of code that can't start a string, a char literal or a comment
PLAIN = re.compile(r"[^/\"'\nrbc]+")
STRING_BODY = re.compile(r'(?:[^"\\]|\\.)*', re.DOTALL)
CHAR_LITERAL = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'")


@functools.lru_cache(maxsize=64)
def lex(text: str) -> list[tuple[str, str, str]]:
    """Each line of a Rust file as (code, strings, comments): the code with every string literal
    replaced by "" and comments removed, the text of the strings on the line, and the text of its
    comments. Close enough for line checks; not a parser."""
    lines = text.split("\n")
    code = [[] for _ in lines]
    strs = [[] for _ in lines]
    comm = [[] for _ in lines]
    i, n, line = 0, len(text), 0

    def ident_before(at: int) -> bool:
        return at > 0 and (text[at - 1].isalnum() or text[at - 1] == "_")

    def take(start: int, end: int, into) -> None:
        nonlocal line
        for k, part in enumerate(text[start:end].split("\n")):
            if k:
                line += 1
            into[line].append(part)

    while i < n:
        if m := PLAIN.match(text, i):
            code[line].append(m.group())
            i = m.end()
            continue
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            comm[line].append(text[i + 2:end])
            i = end
        elif text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            take(i + 2, max(i + 2, j - 2), comm)
            i = j
        elif (m := RAW_STRING.match(text, i)) and not ident_before(i):
            close = '"' + m.group(1)
            end = text.find(close, m.end())
            end = n if end < 0 else end
            code[line].append('""')
            take(m.end(), end, strs)
            i = end + len(close)
        elif c == '"' or (c in "bc" and text.startswith('"', i + 1) and not ident_before(i)):
            j = i + (1 if c == '"' else 2)
            code[line].append('""')
            end = STRING_BODY.match(text, j).end()
            take(j, end, strs)
            i = end + 1
        elif c == "'" and (m := CHAR_LITERAL.match(text, i)):
            code[line].append("' '")
            i = m.end()
        else:
            code[line].append(c)
            i += 1
    out = []
    for raw, a, b, c in zip(lines, code, strs, comm):
        text = "".join(a)
        # code after a string or comment that began on an earlier line keeps the line's indentation
        if text.strip() and not text[:1].isspace() and raw[:1].isspace():
            text = raw[:indent(raw)] + text
        out.append((text, " ".join(b), " ".join(c)))
    return out


def indent(text: str) -> int:
    return len(text) - len(text.lstrip())


def test_lines(lexed: list[tuple[str, str, str]]) -> set[int]:
    """Line numbers (1-based) inside an item marked #[cfg(test)]: a mod tests { } block, or a function."""
    found = set()
    for i, (code, _, _) in enumerate(lexed):
        if not re.match(r"\s*#\[cfg\(test\)\]", code):
            continue
        j = i + 1
        while j < len(lexed) and (not lexed[j][0].strip() or lexed[j][0].lstrip().startswith("#[")):
            j += 1
        if j >= len(lexed) or not lexed[j][0].rstrip().endswith("{"):
            continue
        depth = indent(lexed[j][0])
        k = j + 1
        while k < len(lexed) and not (lexed[k][0].strip() == "}" and indent(lexed[k][0]) == depth):
            k += 1
        found.update(range(i + 1, k + 2))
    return found


def cfg_test_module(path: str, head_text) -> bool:
    """Whether a source file is a module its parent declares under #[cfg(test)] (mod tests;)."""
    directory, name = os.path.split(path)
    module = os.path.basename(directory) if name == "mod.rs" else name.removesuffix(".rs")
    parent_dir = os.path.dirname(directory) if name == "mod.rs" else directory
    parents = [os.path.join(parent_dir, f) for f in ("lib.rs", "main.rs", "mod.rs")]
    parents.append(parent_dir + ".rs")
    for parent in parents:
        text = head_text(parent)
        if text and re.search(r"#\[cfg\(test\)\]\s*(?:#\[[^\]]*\]\s*)*(pub(\([^)]*\))?\s+)?mod\s+" + re.escape(module) + r"\s*;", text):
            return True
    return False


def file_kind(path: str, packages: dict, head_text) -> str:
    """test (tests, test support), cli (a binary, a build script, a command crate) or lib."""
    wrapped = "/" + path
    package = owner(path, packages)
    if (re.search(r"/(tests|benches|examples)/", wrapped) or os.path.basename(path) in ("tests.rs", "testing.rs")
            or "/src/tests/" in wrapped or package == "ace-testkit" or cfg_test_module(path, head_text)):
        return "test"
    if (package is None or os.path.basename(path) in ("build.rs", "main.rs") or "/src/bin/" in wrapped
            or package in CLI_CRATES):
        return "cli"
    return "lib"


# --- mechanical leads -----------------------------------------------------------------


def unquote(path: str) -> str:
    """Undo git's C-style quoting of a path with unusual characters."""
    if path.startswith('"') and path.endswith('"'):
        return codecs.escape_decode(path[1:-1].encode())[0].decode("utf-8", "replace")
    return path


def added_lines(diff: str) -> dict[str, set[int]]:
    """New-side line numbers of the lines a diff adds, per file."""
    added: dict[str, set[int]] = {}
    path, line, in_header = None, 0, False
    for text in diff.splitlines():
        if text.startswith("diff --git "):
            path, in_header = None, True
        elif in_header and text.startswith("+++ "):
            target = unquote(text[4:].rstrip("\t"))
            path = None if target == "/dev/null" else target.removeprefix("b/")
        elif match := HUNK.match(text):
            line, in_header = int(match.group(1)), False
        elif path is not None and not in_header:
            if text.startswith("+"):
                added.setdefault(path, set()).add(line)
                line += 1
            elif text.startswith(" "):
                line += 1
    return added


def removed_text(diff: str) -> str:
    """The text of the lines a diff removes."""
    return "\n".join(t[1:] for t in diff.splitlines() if t.startswith("-") and not t.startswith("---"))


WAIT = re.compile(r"\.(?:(?:recv|lock|acquire|acquire_owned|join_next|notified|changed|read|write)\(\)\s*\.await"
                  r"|(?:recv|join|wait)\(\)(?!\s*\.await))|\b\w*handles?\s*\.await|\btask\s*\.await")
NETWORK = re.compile(r"\b(?:TcpStream|UnixStream)::connect\(|\breqwest::get\(|\breqwest::Client::new\(\)")
CLOCK = re.compile(r"\b(?:Utc::now|SystemTime::now|OffsetDateTime::now_utc|Local::now)\(\)")
QUERY_START = re.compile(r"\b(?:sqlx::)?query(?:_as|_scalar|_file|_file_as)?(?:!|::<[^>]*>)?\(|\bQueryBuilder::")
QUERY_END = re.compile(r"\.(?:fetch\w*|execute)\(|;\s*$")
PRINT = re.compile(r"(?<![\w:])(?:e?println|e?print)!\(")
DBG = re.compile(r"(?<![\w:])dbg!\(")
LOG_ERROR = re.compile(r"\b(?:tracing::)?(?:error|warn)!\(")
LOG_ERROR_ONLY = re.compile(r"\b(?:tracing::)?error!\(")
UNCHAINED = re.compile(r"\{(?:e|err|error|source)\}|(?<![?\w])%(?:e|err|error|source)\b")
SLEEP = re.compile(r"\b(?:tokio::time::sleep|std::thread::sleep|thread::sleep|time::sleep|sleep)\(")
PG_SLEEP = re.compile(r"\bpg_sleep\s*\(", re.IGNORECASE)
LOG_ALL_THREADS = re.compile(r"\bLogCapture::all_threads\s*\(")
TEST_ACCEPT = re.compile(r"\.accept\(\)\s*\.await")
IGNORE = re.compile(r"#\[ignore\]")
OFFSET_SQL = re.compile(r"\bOFFSET\b|\boffset\s+(?:\$\d+|\d+|\?)")
DB_CALL = re.compile(r"\.(?:fetch_one|fetch_optional|fetch_all|fetch|execute)\(")
LOOP = re.compile(r"^\s*(?:(?:'\w+:\s*)?(?:for\b.*\bin\b|while\b|loop\b))")
FN = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"\w+\"\s+)?fn\s+(\w+)")
TODO = re.compile(r"(?<![\w:])(?:todo|unimplemented)!\(")
SQL_WORDS = re.compile(r"\b(?:SELECT|INSERT INTO|UPDATE|DELETE FROM|WHERE)\b")
SHELL = re.compile(r'Command::new\(\s*"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|dash)"\s*\)')


def commented(lexed, index: int, above: int = 1) -> bool:
    """Whether the line, or one of the `above` lines right before it, has a comment."""
    return any(lexed[k][2].strip() for k in range(max(0, index - above), index + 1))


def in_loop(lexed, index: int) -> bool:
    """Whether a line sits in a for, while or loop body of its function, by rustfmt's indentation."""
    current = indent(lexed[index][0])
    for k in range(index - 1, -1, -1):
        code = lexed[k][0]
        if not code.strip() or indent(code) >= current:
            continue
        if FN.match(code) or re.match(r"\s*(impl|mod|trait)\b", code):
            return False
        if LOOP.match(code):
            return True
        current = indent(code)
        if current == 0:
            return False
    return False


def in_select(lexed, index: int) -> bool:
    """Whether a line is an arm of a select! a few lines up (its timeout or cancel arm bounds it)."""
    current = indent(lexed[index][0])
    for k in range(index - 1, max(-1, index - 30), -1):
        code = lexed[k][0]
        if code.strip() and indent(code) < current:
            if "select!" in code or "select_biased!" in code:
                return True
            current = indent(code)
    return False


def assigned(lexed, index: int) -> bool:
    """Whether the statement a line ends is a let, an assignment or a return, by the lines back to
    the one before it."""
    parts = [lexed[index][0]]
    for k in range(index - 1, max(-1, index - 12), -1):
        code = lexed[k][0].rstrip()
        if code.endswith((";", "{", "}")) or not code:
            break
        parts.append(code)
    text = " ".join(reversed(parts))
    return re.search(r"\blet\b|\breturn\b|(?<![=!<>])=(?![=>])", text) is not None


def macro_call(lexed, index: int, start: int, limit: int = 12) -> str:
    """The code and strings of a macro call from its opening parenthesis (at `start` of line
    `index`) to the one that closes it."""
    depth, parts = 1, []
    for k in range(index, min(len(lexed), index + limit)):
        code = lexed[k][0][start:] if k == index else lexed[k][0]
        end = None
        for pos, ch in enumerate(code):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0:
                end = pos
                break
        parts.append(code[:end] if end is not None else code)
        parts.append(lexed[k][1])
        if end is not None:
            break
    return " ".join(parts)


def bare_log_call(lexed, index: int, start: int) -> bool:
    """Whether a tracing::error!(...) call opens straight with a message string and no structured fields."""
    parts = [lexed[index][0][start:]]
    for k in range(index + 1, min(len(lexed), index + 4)):
        parts.append(lexed[k][0])
    head = " ".join(parts).lstrip()
    return head.startswith('""')


def hidden_source(lexed, index: int) -> str | None:
    """For a thiserror #[error("...")] line, the source field its message doesn't name, if any:
    a #[from] or #[source] field, or one named source."""
    message = " ".join(lexed[k][1] for k in range(index, min(len(lexed), index + 3)) if k == index or lexed[k][0].lstrip().startswith(('"', ')')))
    k = index + 1
    while k < len(lexed) and lexed[k][0].lstrip().startswith(("#[", '"', ")")) and "#[error(" not in lexed[k][0]:
        k += 1
    if k >= len(lexed):
        return None
    head = lexed[k][0]
    fields = []
    if re.search(r"\w+\s*\(", head):
        inner = head[head.find("(") + 1:]
        if re.search(r"#\[(from|source)\]", inner):
            fields.append("0")
    elif head.rstrip().endswith("{"):
        attr = False
        for j in range(k + 1, min(len(lexed), k + 15)):
            line = lexed[j][0].strip()
            if line.startswith("}"):
                break
            if re.match(r"#\[(from|source)\]", line):
                attr = True
                line = re.sub(r"^#\[(from|source)\]\s*", "", line)
                if not line:
                    continue
            if m := re.match(r"(\w+)\s*:", line):
                if attr or m.group(1) == "source":
                    fields.append(m.group(1))
                attr = False
    for field in fields:
        if not re.search(r"\{\.?" + re.escape(field) + r"\b|\{\}", message):
            return field
    return None


def statement(lexed, index: int, back: int, forward: int) -> str:
    return " ".join(lexed[k][0] for k in range(max(0, index - back), min(len(lexed), index + forward + 1)))


def scan_rust(path: str, source: str, added: set[int], kind: str) -> list[dict]:
    lexed = lex(source)
    tests = test_lines(lexed) if kind != "test" else set(range(1, len(lexed) + 1))
    leads = []
    raw = source.split("\n")
    open_query = -1
    # a typed error's Display names its source here (error-hides-source checks that), so only an
    # anyhow error logged with {e} loses its chain
    uses_anyhow = "anyhow" in source

    def lead(index: int, check: str, dimension: str) -> None:
        leads.append({"check": check, "dimension": dimension, "file": path, "line": index + 1, "text": raw[index].strip()[:200]})

    for index, (code, strs, _) in enumerate(lexed):
        if QUERY_START.search(code):
            open_query = index
        number = index + 1
        if number not in added:
            if open_query >= 0 and QUERY_END.search(code):
                open_query = -1
            continue
        test = number in tests
        lib = kind == "lib" and not test
        if IGNORE.search(code):
            lead(index, "ignore-without-reason", "tests")
        if test:
            # in a loop, a sleep is a poll's interval
            if SLEEP.search(code) and not in_loop(lexed, index) and not commented(lexed, index):
                lead(index, "sleep-in-test", "tests")
            if PG_SLEEP.search(strs) and not commented(lexed, index):
                lead(index, "pg-sleep-in-test", "tests")
            if LOG_ALL_THREADS.search(code) and not commented(lexed, index):
                lead(index, "all-threads-log-capture", "tests")
            if TEST_ACCEPT.search(code) and "timeout(" not in statement(lexed, index, 3, 0) \
                    and not commented(lexed, index) and not in_select(lexed, index):
                lead(index, "unbounded-test-accept", "tests")
        else:
            if WAIT.search(code) and lib and "timeout(" not in statement(lexed, index, 3, 0) \
                    and not commented(lexed, index) and not in_select(lexed, index):
                lead(index, "unbounded-wait", "uptime")
            if NETWORK.search(code) and lib and "timeout" not in statement(lexed, index, 1, 3) and not commented(lexed, index):
                lead(index, "no-timeout", "uptime")
            if CLOCK.search(code) and (".bind(" in code or open_query >= 0) and not commented(lexed, index):
                lead(index, "app-clock", "uptime")
            if PRINT.search(code) and lib and not commented(lexed, index):
                lead(index, "print-in-library", "logging")
            if DBG.search(code):
                lead(index, "dbg", "logging")
            if uses_anyhow and (m := LOG_ERROR.search(code)) and UNCHAINED.search(macro_call(lexed, index, m.end())) \
                    and not commented(lexed, index, 1):
                lead(index, "error-without-chain", "logging")
            if lib and (m := LOG_ERROR_ONLY.search(code)) and bare_log_call(lexed, index, m.end()) \
                    and not commented(lexed, index, 1):
                lead(index, "bare-error-log", "logging")
            if "#[error(" in code and "transparent" not in code and hidden_source(lexed, index):
                lead(index, "error-hides-source", "logging")
            if re.search(r"\.ok\(\)\s*;\s*$", code) and not assigned(lexed, index) and not commented(lexed, index):
                lead(index, "dropped-error", "logging")
            if DB_CALL.search(code) and lib and in_loop(lexed, index) and not commented(lexed, index):
                lead(index, "query-in-loop", "performance")
            if TODO.search(code):
                lead(index, "todo", "correctness")
            if "format!(" in code and SQL_WORDS.search(strs) and not commented(lexed, index):
                lead(index, "sql-format", "correctness")
            if "Command::new(" in code and SHELL.search(raw[index]):
                lead(index, "shell-command", "correctness")
        if OFFSET_SQL.search(strs) and (SQL_WORDS.search(strs) or "LIMIT" in strs or open_query >= 0):
            lead(index, "offset-paging", "performance")
        if open_query >= 0 and QUERY_END.search(code):
            open_query = -1
    return leads


def ends(text: str, keep: int = 500) -> str:
    """The first and last `keep` characters of a text, so a long stderr keeps its first error and its
    last line."""
    text = text.strip()
    return text if len(text) <= 2 * keep else f"{text[:keep]} [...] {text[-keep:]}"


def wall_clock_leads(files: list[dict], out: str | None = None) -> tuple[list[dict], str | None]:
    """The wall-clock check's leads: the assertions that cap an elapsed time or floor a time
    remaining, in the lines each file's "lines" names. make test runs the same check over the
    tree (crates/ace-wall-clock). It runs in the dev container of the ace-rs checkout this script
    is in, with the sources on stdin, so it reads the reviewed tree and a site's files as well as
    ace-rs's. Returns the leads, and why there are none when the check couldn't run; with a bundle
    directory `out`, a failed run's whole stderr goes to wall-clock-stderr.txt there."""
    if not files:
        return [], None
    checkout = ace_rs_checkout()
    prefix = dev_exec(checkout)
    if not prefix:
        return [], f"{checkout} has no dev service to run ace-wall-clock in"

    def failed(reason: str, stderr: str) -> tuple[list[dict], str]:
        if out and stderr.strip():
            write(out, "wall-clock-stderr.txt", stderr)
            reason += f" (all of it in {os.path.join(out, 'wall-clock-stderr.txt')})"
        return [], reason

    try:
        # `docker compose exec` exits 1 when the service isn't running, which the check's own exit 1 (a
        # hit) can't be told from, so the container is asked first, as checks.sh does
        ready = subprocess.run(shlex.split(prefix) + ["true"], cwd=checkout, capture_output=True, text=True,
                               timeout=120)
    except (OSError, subprocess.TimeoutExpired) as error:
        return [], f"ace-rs's dev container couldn't be reached (make up in {checkout}): {error}"
    if ready.returncode != 0:
        return failed(f"ace-rs's dev container isn't running (make up in {checkout}): {ends(ready.stderr)}",
                      ready.stderr)
    # Build ace-wall-clock into its own target dir under its own lock so prepare.py never blocks
    # behind a concurrent workspace cargo build in /workspace/target.
    wc_cmd = (
        f'if command -v flock >/dev/null 2>&1; then '
        f'mkdir -p "$(dirname {WALL_CLOCK_LOCK_PATH})" && '
        f'exec flock -w 900 {WALL_CLOCK_LOCK_PATH} '
        f'cargo run --locked --quiet --target-dir {WALL_CLOCK_TARGET_DIR} -p ace-wall-clock -- --stdin --json; '
        f'else exec cargo run --locked --quiet --target-dir {WALL_CLOCK_TARGET_DIR} -p ace-wall-clock -- --stdin --json; fi'
    )
    command = shlex.split(prefix) + ["sh", "-c", wc_cmd]
    try:
        # the first run in a container builds the check, which takes about a minute
        done = subprocess.run(command, cwd=checkout, input=json.dumps({"files": files}), capture_output=True,
                              text=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as error:
        return [], f"ace-wall-clock didn't run: {error}"
    if done.returncode not in (0, 1):
        return failed(f"ace-wall-clock exited {done.returncode}: {ends(done.stderr)}", done.stderr)
    try:
        hits = json.loads(done.stdout)
    except json.JSONDecodeError as error:
        return failed(f"ace-wall-clock printed no JSON ({error}): stdout {done.stdout[-200:]!r}, "
                      f"stderr {ends(done.stderr)!r}", done.stderr)
    return [{"check": "wall-clock-assert", "dimension": "tests", "file": hit["file"], "line": hit["line"],
             "text": hit["text"][:200]} for hit in hits], None


# --- migrations -----------------------------------------------------------------------


def sql_statements(text: str) -> list[tuple[int, int, str, bool]]:
    """Each statement of a SQL file: its first and last line (1-based), its text without comments,
    and whether a comment sits right above it."""
    out, start, buf, note, prev_comment = [], None, [], False, False
    for number, line in enumerate(text.split("\n"), 1):
        bare = line.split("--", 1)[0]
        if start is None:
            if not bare.strip():
                prev_comment = line.strip().startswith("--") or (prev_comment and not line.strip())
                continue
            start, note = number, prev_comment
        buf.append(bare)
        if bare.rstrip().endswith(";"):
            out.append((start, number, " ".join(buf), note))
            start, buf, prev_comment = None, [], False
    if buf:
        out.append((start, len(text.split("\n")), " ".join(buf), note))
    return out


def scan_migration(path: str, source: str, added: set[int]) -> list[dict]:
    statements = sql_statements(source)
    created = {m.group(1).lower() for _, _, s, _ in statements
               for m in [re.search(r"\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w.\"]+)", s, re.IGNORECASE)] if m}
    bounded = re.search(r"\block_timeout\b", source, re.IGNORECASE) is not None
    raw = source.split("\n")
    leads = []
    for first, last, text, _ in statements:
        if not any(n in added for n in range(first, last + 1)):
            continue
        flat = " ".join(text.split())
        table = None
        if m := re.search(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY)(?:IF\s+NOT\s+EXISTS\s+)?[\w\"]*\s*ON\s+(?:ONLY\s+)?([\w.\"]+)", flat, re.IGNORECASE):
            table = m.group(1)
        elif m := re.search(r"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([\w.\"]+)\s+.*\b(?:ALTER\s+COLUMN\s+\S+\s+(?:SET\s+DATA\s+)?TYPE|SET\s+NOT\s+NULL"
                            r"|ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?\S+\s+[^,]*\bNOT\s+NULL\b(?![^,]*\bDEFAULT\b)"
                            r"|ADD\s+(?:CONSTRAINT\s+\S+\s+)?(?:FOREIGN\s+KEY|CHECK|UNIQUE|PRIMARY\s+KEY|EXCLUDE)(?![^,]*\bNOT\s+VALID\b))", flat, re.IGNORECASE):
            table = m.group(1)
        elif m := re.search(r"^\s*(?:UPDATE\s+(?:ONLY\s+)?([\w.\"]+)\s+(?:AS\s+)?\w*\s*SET\b|DELETE\s+FROM\s+(?:ONLY\s+)?([\w.\"]+))", flat, re.IGNORECASE):
            table = m.group(1) or m.group(2)
        if table and table.lower() not in created and not bounded:
            leads.append({"check": "blocking-migration", "dimension": "uptime", "file": path, "line": first,
                          "text": raw[first - 1].strip()[:200]})
        if OFFSET_SQL.search(flat) and re.search(r"\bSELECT\b", flat, re.IGNORECASE):
            leads.append({"check": "offset-paging", "dimension": "performance", "file": path, "line": first, "text": raw[first - 1].strip()[:200]})
    return leads


def migration_leads(repo: str, merge_base: str, base: str | None, changed: list[tuple[str, str, str]]) -> list[dict]:
    """Applied migrations the change edits, and new ones numbered out of order."""
    leads = []
    existing: dict[str, set[int]] = {}
    for rev in {merge_base, base} - {None}:
        for path in git(repo, "ls-tree", "-r", "--name-only", rev, check=False).splitlines():
            if m := MIGRATION.search(path):
                existing.setdefault(os.path.dirname(path), set()).add(int(m.group(2)))
    new_numbers: dict[str, list[int]] = {}
    for status, old, path in changed:
        if MIGRATION.search(old) and status[0] in "MDR" and show(repo, merge_base, old) is not None:
            leads.append({"check": "edited-migration", "dimension": "uptime", "file": old, "line": 1,
                          "text": f"{'deleted' if status[0] == 'D' else 'renamed' if status[0] == 'R' else 'edited'}: {old}"})
        if status[0] in "AR" and (m := MIGRATION.search(path)):
            new_numbers.setdefault(os.path.dirname(path), []).append(int(m.group(2)))
            directory, number = os.path.dirname(path), int(m.group(2))
            highest = max(existing.get(directory, {0}))
            if number <= highest or new_numbers[directory].count(number) > 1:
                leads.append({"check": "migration-order", "dimension": "correctness", "file": path, "line": 1,
                              "text": f"number {number}; the base's highest is {highest}"})
    return leads


# --- copied functions -----------------------------------------------------------------


def rust_functions(text: str):
    """(name, first line, last line, key, anchor) of each function: the key is its parameters and
    body, strings included, with whitespace and its name taken out; the anchor is its longest line
    as written, for git grep to find the files that may hold a copy."""
    lexed = lex(text)
    raw = text.split("\n")
    for i, (code, _, _) in enumerate(lexed):
        m = FN.match(code)
        if not m:
            continue
        attrs = " ".join(lexed[k][0] for k in range(max(0, i - 3), i))
        if re.search(r"#\[(?:\w+::)*test\b", attrs):
            continue
        depth, started, body, j = 0, False, [], i
        while j < len(lexed):
            text = lexed[j][0]
            if not started and ";" in text and "{" not in text:
                break  # a declaration with no body
            for ch in text:
                if ch == "{":
                    depth, started = depth + 1, True
                elif ch == "}":
                    depth -= 1
            body.append(text + " " + lexed[j][1])
            if started and depth <= 0:
                break
            j += 1
        if not started or depth > 0:
            continue
        joined = " ".join(body)
        inner = joined[joined.find("{") + 1:]
        if inner.count(";") < COPY_MIN_STATEMENTS:
            continue
        # the parameters and return type, from just after the name to the body
        signature = joined[joined.find(m.group(1)) + len(m.group(1)):joined.find("{")]
        key = re.sub(r"\s+", "", signature + "|" + inner)
        anchor = max((line.strip() for line in raw[i + 1:j]), key=len, default="")
        yield m.group(1), i + 1, j + 1, key, anchor


def read_tree_files(repo: str, tree: str, paths: list[str]) -> dict[str, str]:
    """The text of several files of a tree, through one git cat-file."""
    if not paths:
        return {}
    request = "".join(f"{tree}:{p}\n" for p in paths).encode()
    data = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input=request, capture_output=True).stdout
    out, pos = {}, 0
    for path in paths:
        end = data.index(b"\n", pos)
        header = data[pos:end].decode()
        pos = end + 1
        if header.endswith(" missing"):
            continue
        size = int(header.split()[2])
        out[path] = data[pos:pos + size].decode("utf-8", "replace")
        pos += size + 1
    return out


def copied_functions(repo: str, tree: str, added: dict[str, set[int]], head_text) -> list[dict]:
    """Functions the change adds whose parameters and body repeat another function in the repo."""
    new = []
    for path, lines in added.items():
        if path.endswith(".rs") and lines:
            for name, first, _, key, anchor in rust_functions(head_text(path) or ""):
                if first in lines and len(anchor) >= COPY_ANCHOR_MIN:
                    new.append((path, name, first, key, anchor))
    if not new:
        return []
    args = [a for *_, anchor in new for a in ("-e", anchor)]
    found_files = git(repo, "grep", "-l", "-F", *args, tree, "--", "*.rs", check=False).splitlines()
    candidates = sorted({line.split(":", 1)[1] for line in found_files if ":" in line})
    texts = read_tree_files(repo, tree, candidates)
    wanted = {key for *_, key, _ in new}
    found: dict[str, list[tuple[str, int, str]]] = {}
    for path, text in texts.items():
        for name, first, _, key, _ in rust_functions(text):
            if key in wanted:
                found.setdefault(key, []).append((path, first, name))
    leads = []
    for path, name, first, key, _ in new:
        others = [o for o in found.get(key, []) if o[:2] != (path, first)]
        if others:
            other_path, other_line, other_name = others[0]
            leads.append({"check": "copied-function", "dimension": "design", "file": path, "line": first,
                          "text": f"{name} repeats {other_path}:{other_line} {other_name}"})
    return leads


# --- stale references -----------------------------------------------------------------

ITEM = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|const\s+|unsafe\s+)*(?:fn|struct|enum|trait|type|const|static|mod)\s+(\w+)", re.MULTILINE)
ENV_VAR = re.compile(r"\bACE_RS_[A-Z0-9_]{3,}\b")


def rust_items(source: str | None) -> set[str]:
    if not source:
        return set()
    return set(ITEM.findall("\n".join(code for code, _, _ in lex(source))))


def distinctive(name: str) -> bool:
    """Whether a name is specific enough that a doc line naming it means this one."""
    core = name.strip("_")
    return (len(core) >= 6 and not core.startswith("test") and not core.isupper()
            and ("_" in core or re.search(r"[a-z][A-Z]", core) is not None))


def yaml_keys(text: str | None) -> set[str]:
    """The dotted key paths of a YAML file's mappings, by indentation. Lists and flow mappings are
    passed over: enough to see a key go, not a YAML parser."""
    keys, stack = set(), []
    for line in (text or "").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^(\s*)([A-Za-z_][\w-]*)\s*:(\s|$)", line)
        if not m:
            continue
        depth = len(m.group(1))
        while stack and stack[-1][0] >= depth:
            stack.pop()
        path = ".".join([k for _, k in stack] + [m.group(2)])
        keys.add(path)
        stack.append((depth, m.group(2)))
    return keys


def name_ref(kind: str, term: str, pattern: str) -> dict:
    return {"removed": kind, "ref": term, "pattern": re.compile(pattern)}


def path_ref(kind: str, path: str) -> dict:
    tail = "" if path.endswith("/") else r"(?![\w-])"
    return name_ref(kind, path, r"(?<![\w/.-])" + re.escape(path) + tail)


def removed_refs(repo: str, tree: str, merge_base: str, changed: list[tuple[str, str, str]], diff: str, head_text) -> list[dict]:
    """A doc-line pattern for every path, Rust item, ACE_RS_ variable and YAML key the change removes."""
    # sqlx's query files are named by hash, which no doc names
    removed_files = [old for status, old, _ in changed if status[0] in "DR" and not old.startswith(".sqlx/")]
    present = set(git(repo, "ls-tree", "-r", "-t", "--name-only", tree).splitlines())
    gone = set()
    for old in removed_files:
        parent = os.path.dirname(old)
        while parent and parent not in present:
            gone.add(parent)
            parent = os.path.dirname(parent)
    gone_dirs = sorted(d for d in gone if os.path.dirname(d) not in gone)

    refs = [path_ref("directory", d + "/") for d in gone_dirs]
    refs += [path_ref("file", old) for old in removed_files if not any(old.startswith(d + "/") for d in gone_dirs)]

    names = set()
    for status, old, path in changed:
        if old.endswith(".rs"):
            after = set() if status[0] == "D" else rust_items(head_text(path))
            names |= {n for n in rust_items(show(repo, merge_base, old)) - after if distinctive(n)}
    if names:
        # a name that moved to another file still exists and isn't stale
        pattern = r"(fn|struct|enum|trait|type|const|static|mod)[[:space:]]+(" + "|".join(sorted(names)) + r")\b"
        found = git(repo, "grep", "-h", "-E", pattern, tree, "--", "*.rs", check=False)
        names -= set(re.findall(r"(?:fn|struct|enum|trait|type|const|static|mod)\s+(\w+)", found))
    # docs here name a Rust item in backticks; a bare word is as often ace3's name for the same thing
    refs += [name_ref("Rust item", n, r"`[^`]*\b" + re.escape(n) + r"\b[^`]*`") for n in sorted(names)]

    variables = set(ENV_VAR.findall(removed_text(diff)))
    if variables:
        still = git(repo, "grep", "-h", "-o", "-E", "|".join(sorted(variables)), tree, check=False)
        variables -= set(ENV_VAR.findall(still))
    refs += [name_ref("variable", v, r"\b" + re.escape(v) + r"\b") for v in sorted(variables)]

    for status, old, path in changed:
        if not old.endswith((".yaml", ".yml")) or old.startswith(DOC_SKIP):
            continue
        after = set() if status[0] == "D" else yaml_keys(head_text(path))
        keys = yaml_keys(show(repo, merge_base, old)) - after
        for key in sorted(k for k in keys if k.rpartition(".")[0] not in keys):
            leaf = key.rsplit(".", 1)[-1]
            if distinctive(leaf):
                refs.append(name_ref("YAML key", f"{leaf}:", r"(?<![\w.])" + re.escape(leaf) + r":"))
                if "." in key:
                    tail = ".".join(key.split(".")[-2:])
                    refs.append(name_ref("YAML key", tail, r"(?<![\w.])" + re.escape(tail) + r"(?!\w)"))
    return refs


def stale_references(refs: list[dict], docs: list[str], head_text, added: dict[str, set[int]]) -> list[dict]:
    """Doc lines naming something the change removes, except lines the change itself writes."""
    leads, hits = [], {}
    for doc in docs:
        for number, line in enumerate((head_text(doc) or "").splitlines(), 1):
            if number in added.get(doc, ()):
                continue
            ref = next((r for r in refs if r["pattern"].search(line)), None)
            if ref:
                hits[ref["ref"]] = hits.get(ref["ref"], 0) + 1
                if hits[ref["ref"]] <= STALE_HITS_PER_REF:
                    leads.append({"check": "stale-reference", "dimension": "design", "file": doc, "line": number,
                                  "text": line.strip()[:200], "ref": ref["ref"], "removed": ref["removed"]})
    for lead in leads:
        lead["hits"] = hits[lead["ref"]]
    return leads


# --- all the leads --------------------------------------------------------------------


def undeclared_tests(changed: list[tuple[str, str, str]], head_text) -> list[dict]:
    """Test files the change adds beside a tests/main.rs that doesn't declare them."""
    leads = []
    for status, _, path in changed:
        if status[0] not in "AR":
            continue
        m = re.match(r"^(.*?/)?tests/(\w+)(?:\.rs|/mod\.rs)$", path)
        if not m or m.group(2) == "main":
            continue
        main = head_text(f"{m.group(1) or ''}tests/main.rs")
        if main is not None and not re.search(r"(?m)^(?:pub )?mod " + m.group(2) + r"[ \t]*;[ \t]*$", main):
            leads.append({"check": "undeclared-test-file", "dimension": "tests", "file": path, "line": 1,
                          "text": f"tests/main.rs has no `mod {m.group(2)};`"})
    return leads


def sqlx_data_lead(repo: str, tree: str, changed: list[tuple[str, str, str]], added: dict[str, set[int]], head_text) -> list[dict]:
    """A query macro the change adds or edits with no change to .sqlx/, in a repo that keeps one."""
    paths = {p for _, _, p in changed}
    if any(p.startswith(".sqlx/") for p in paths) or not git(repo, "ls-tree", "--name-only", tree, ".sqlx", check=False).strip():
        return []
    for path, lines in sorted(added.items()):
        if path.endswith(".rs") and lines:
            for number, line in enumerate((head_text(path) or "").split("\n"), 1):
                if number in lines and re.search(r"\bquery(?:_as|_scalar|_file|_file_as)?!\(", line):
                    return [{"check": "sqlx-data", "dimension": "correctness", "file": path, "line": number, "text": line.strip()[:200]}]
    return []


def find_leads(repo: str, tree: str, merge_base: str, base: str | None, changed: list[tuple[str, str, str]], head_text,
               packages: dict, diff: str, full_added: dict[str, set[int]],
               scan_added: dict[str, set[int]], out: str | None = None) -> tuple[list[dict], str | None]:
    """The leads among the lines of scan_added that the change adds, and the doc lines left naming what it
    removes; and why the wall-clock check's are missing, when they are."""
    added = {path: full_added.get(path, set()) & lines for path, lines in scan_added.items()}
    scan_paths = {p for p, lines in added.items() if lines}
    leads = []
    rust = []
    for status, _, path in changed:
        if status[0] == "D" or path not in scan_paths:
            continue
        if path.endswith(".rs"):
            kind = file_kind(path, packages, head_text)
            source = head_text(path) or ""
            leads.extend(scan_rust(path, source, added[path], kind))
            rust.append({"path": path, "source": source, "test": kind == "test", "lines": sorted(added[path])})
        elif MIGRATION.search(path):
            leads.extend(scan_migration(path, head_text(path) or "", added[path]))
    scanned = [c for c in changed if c[2] in scan_paths or c[0][0] == "D"]
    leads.extend(migration_leads(repo, merge_base, base, scanned))
    leads.extend(undeclared_tests(scanned, head_text))
    leads.extend(sqlx_data_lead(repo, tree, scanned, added, head_text))
    leads.extend(copied_functions(repo, tree, added, head_text))
    refs = removed_refs(repo, tree, merge_base, changed, diff, head_text)
    if refs:
        docs = [p for p in git(repo, "ls-tree", "-r", "--name-only", tree).splitlines()
                if p.endswith(".md") and not p.startswith(DOC_SKIP) and not os.path.basename(p).startswith("CHANGELOG")]
        leads.extend(stale_references(refs, docs, head_text, full_added))
    wall_clock, skipped = wall_clock_leads(rust, out)
    leads.extend(wall_clock)
    return leads, skipped


def check(repo: str, tree: str, merge_base: str, base: str | None, changed: list[tuple[str, str, str]], diff: str,
          head_text, packages: dict) -> int:
    """Print what the mechanical checks find in the lines the change adds, each with its fix; 1 if
    anything, 2 if the wall-clock check couldn't run, so a fix loop can't end on a check that never ran."""
    added = added_lines(diff)
    leads, skipped = find_leads(repo, tree, merge_base, base, changed, head_text, packages, diff, added, added)
    leads.sort(key=lambda lead: (lead["file"], lead["line"]))
    found = [f"{lead['file']}:{lead['line']}  {lead['check']}  {lead['text']}\n    fix: {CHECK_FIXES[lead['check']]}" for lead in leads]
    if skipped:
        print("\n".join(found + [f"the wall-clock check didn't run, so its leads are missing: {skipped}"]))
        return 2
    print("\n".join(found + [f"{len(found)} line(s) to fix or justify" if found else "nothing found"]))
    return 1 if found else 0


# --- delta, scope selection, and verified checks cache --------------------------------


def parse_name_status(raw: str) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = [unquote(p) for p in line.split("\t")]
        out.append((parts[0], parts[1], parts[-1]))
    return out


def compute_delta(repo: str, previous_target: dict, merge_base: str, tree: str,
                  changed_paths: set[str], force_full: bool) -> dict:
    """Compute whether this round is a delta over the previous finished round.

    When the merge-base moved (a rebase onto an updated base branch), replay the previous
    round's tree onto the new merge-base with `git merge-tree --write-tree --name-only
    --no-messages --merge-base=...`. Cleanly merged files are diffed against the 3-way
    merged tree (so untouched PR files drop out); any conflicted files are diffed cleanly
    against the new `merge_base` so conflict markers never enter `delta.patch` and the
    reviewer still inspects only the conflicted files plus any post-rebase edits.
    """
    result = {
        "delta": False,
        "rebased": False,
        "rebased_overlap": [],
        "rebased_conflicts": [],
        "delta_reason": None,
        "delta_diff": "",
        "delta_files": "",
        "delta_changed": [],
        "unchanged": False,
    }
    if not previous_target:
        return result
    previous_tree = previous_target.get("tree", "")
    prev_base = previous_target.get("merge_base", "")
    tree_present = bool(previous_tree) and not subprocess.run(
        ["git", "-C", repo, "cat-file", "-e", f"{previous_tree}^{{tree}}"], capture_output=True).returncode
    same_base = prev_base == merge_base
    if same_base:
        result["unchanged"] = previous_tree == tree or (
            tree_present and not git(repo, "diff", "--name-only", previous_tree, tree).strip())
    if force_full:
        result["delta_reason"] = "--full"
        return result
    if not tree_present:
        result["delta_reason"] = "the last round's tree is no longer in the object store"
        return result

    conflicted: list[str] = []
    if same_base:
        base_tree = previous_tree
    else:
        base_present = bool(prev_base) and not subprocess.run(
            ["git", "-C", repo, "cat-file", "-e", f"{prev_base}^{{commit}}"], capture_output=True).returncode
        if not base_present:
            result["delta_reason"] = "the previous merge-base is no longer in the object store"
            return result
        mt = subprocess.run(
            ["git", "-C", repo, "merge-tree", "--write-tree", "--name-only", "--no-messages",
             f"--merge-base={prev_base}", merge_base, previous_tree],
            capture_output=True, text=True)
        lines = mt.stdout.splitlines()
        base_tree = lines[0].strip() if lines else ""
        if mt.returncode == 0 and re.fullmatch(r"[0-9a-f]{40,64}", base_tree):
            conflicted = []
        elif mt.returncode == 1 and re.fullmatch(r"[0-9a-f]{40,64}", base_tree):
            conflicted = sorted({unquote(line.strip()) for line in lines[1:] if line.strip()})
            if not conflicted:
                result["delta_reason"] = "the rebase conflicted with the base branch"
                return result
        else:
            result["delta_reason"] = "the rebase conflicted with the base branch"
            return result
        base_changed = set(git(repo, "diff", "--name-only", prev_base, merge_base, check=False).splitlines())
        result["rebased"] = True
        result["rebased_overlap"] = sorted(base_changed & changed_paths)
        result["rebased_conflicts"] = conflicted
        result["unchanged"] = False if conflicted else not git(repo, "diff", "--name-only", base_tree, tree).strip()

    if conflicted:
        excludes = [f":(exclude,literal){path}" for path in conflicted]
        includes = [f":(literal){path}" for path in conflicted]
        clean_diff = git(repo, "diff", *DIFF_FLAGS, base_tree, tree, "--", ".", *excludes)
        clean_files = git(repo, "diff", *DIFF_FLAGS, "--name-status", base_tree, tree, "--", ".", *excludes)
        conflict_diff = git(repo, "diff", *DIFF_FLAGS, merge_base, tree, "--", *includes)
        conflict_files = git(repo, "diff", *DIFF_FLAGS, "--name-status", merge_base, tree, "--", *includes)
        parts_diff = [p for p in (clean_diff, conflict_diff) if p]
        parts_files = [p for p in (clean_files, conflict_files) if p]
        delta_diff = "".join(p if p.endswith("\n") else p + "\n" for p in parts_diff)
        delta_files = "".join(p if p.endswith("\n") else p + "\n" for p in parts_files)
    else:
        delta_diff = git(repo, "diff", *DIFF_FLAGS, base_tree, tree)
        delta_files = git(repo, "diff", *DIFF_FLAGS, "--name-status", base_tree, tree)
    result["delta"] = True
    result["delta_diff"] = delta_diff
    result["delta_files"] = delta_files
    result["delta_changed"] = parse_name_status(delta_files)
    return result


def checks_text_passed(text: str) -> bool:
    if not re.search(r"(?m)^== done$", text):
        return False
    exits = re.findall(r"(?m)^exit\[([^\]]+)\]=(\d+)", text)
    return bool(exits) and all(code == "0" for _, code in exits)


def previous_checks_passed(previous_dir: str | None) -> bool:
    if not previous_dir:
        return False
    text = read_file(os.path.join(previous_dir, "checks.txt"))
    return bool(text) and checks_text_passed(text)


def select_checks_scope(full_scope: dict, packages: dict, delta: bool, rebased: bool,
                        delta_changed: list[tuple[str, str, str]], merge_base: str,
                        previous_dir: str | None, previous_target: dict) -> tuple[dict, str, str]:
    """Return (checks_scope, scope_kind, full_checks_base).

    On a non-rebased delta round whose previous round already passed checks after a full-scope
    green run on the same merge-base, narrow checks.sh to packages reachable from the delta.
    """
    prev_full_base = previous_target.get("full_checks_base") or (
        previous_target.get("merge_base") if previous_target.get("checks_scope_kind", "full") == "full" else None
    )
    if delta and not rebased and prev_full_base == merge_base and previous_checks_passed(previous_dir):
        narrowed = test_scope(delta_changed, packages)
        return narrowed, "delta", merge_base
    return full_scope, "full", merge_base


def checks_cache_key(tree: str, merge_base: str, kind: str, scope: dict,
                     sql: bool, manifests: bool, rust_files: list[str]) -> str:
    payload = {
        "v": 1,
        "tree": tree,
        "merge_base": merge_base,
        "kind": kind,
        "workspace": bool(scope.get("workspace")),
        "packages": sorted(scope.get("packages") or []),
        "sql": bool(sql),
        "manifests": bool(manifests),
        "rust_files": sorted(rust_files),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:24]


def save_verified_checks(state_dir: str, tree: str, merge_base: str, kind: str, scope: dict,
                         sql: bool, manifests: bool, rust_files: list[str], checks_text: str,
                         head: str | None = None) -> dict | None:
    """Persist passing checks.txt keyed by tree, merge-base, and exact check scope."""
    if not checks_text_passed(checks_text):
        return None
    cache_dir = os.path.join(state_dir, "verified-checks")
    os.makedirs(cache_dir, exist_ok=True)
    key = checks_cache_key(tree, merge_base, kind, scope, sql, manifests, rust_files)
    verified_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    txt_path = os.path.join(cache_dir, f"{key}.txt")
    meta_path = os.path.join(cache_dir, f"{key}.json")
    meta = {
        "key": key,
        "tree": tree,
        "merge_base": merge_base,
        "head": head,
        "kind": kind,
        "scope": scope,
        "sql": bool(sql),
        "manifests": bool(manifests),
        "rust_files": sorted(rust_files),
        "verified_at": verified_at,
    }
    tmp_txt = txt_path + ".tmp"
    tmp_meta = meta_path + ".tmp"
    with open(tmp_txt, "w", encoding="utf-8") as fp:
        fp.write(checks_text)
    os.replace(tmp_txt, txt_path)
    with open(tmp_meta, "w", encoding="utf-8") as fp:
        json.dump(meta, fp, indent=2)
    os.replace(tmp_meta, meta_path)
    return {**meta, "checks_txt": txt_path}


def lookup_verified_checks(state_dir: str, tree: str, merge_base: str, kind: str,
                           scopes: list[dict], sql: bool, manifests: bool,
                           rust_files: list[str]) -> dict | None:
    """Look up a passing cached checks.txt matching (tree, merge_base) for any acceptable scope."""
    cache_dir = os.path.join(state_dir, "verified-checks")
    if not os.path.isdir(cache_dir):
        return None
    # Try exact requested scope and any wider scope (e.g., full scope subsumes delta scope;
    # sql=True/manifests=True subsumes False).
    sql_opts = [True] if sql else [False, True]
    man_opts = [True] if manifests else [False, True]
    seen: set[str] = set()
    for scope in scopes:
        for s_flag in sql_opts:
            for m_flag in man_opts:
                key = checks_cache_key(tree, merge_base, kind, scope, s_flag, m_flag, rust_files)
                if key in seen:
                    continue
                seen.add(key)
                meta_path = os.path.join(cache_dir, f"{key}.json")
                txt_path = os.path.join(cache_dir, f"{key}.txt")
                meta = load_json(meta_path, None)
                text = read_file(txt_path)
                if not meta or not text:
                    continue
                if meta.get("tree") != tree or meta.get("merge_base") != merge_base:
                    continue
                if not checks_text_passed(text):
                    continue
                return {**meta, "checks_text": text, "checks_txt": txt_path}
    return None


PERF_DIFF_HINT = re.compile(
    r"\b(?:sqlx::|SELECT\b|INSERT\b|UPDATE\b|DELETE\b|OFFSET\b|LIMIT\b|JOIN\b|CREATE\s+INDEX|for\s+\w+\s+in\b|while\b|loop\s*\{|\.fetch_(?:all|one|optional)|\.execute\(|page_limit|keyset|cache|Arc<Mutex|RwLock)",
    re.IGNORECASE,
)
CORE_DIMENSIONS = ("uptime", "logging", "performance", "design", "correctness")


def count_diff_lines(patch: str) -> int:
    """Count added and removed content lines in a unified diff."""
    return sum(
        1 for line in patch.splitlines()
        if line[:1] in "+-" and not line.startswith(("+++", "---"))
    )


def plan_review_fanout(patch: str, changed: list[tuple[str, str, str]], leads: list[dict],
                       force_full: bool) -> dict:
    """Choose compact or standard reviewer fan-out based on active diff size and changed paths.

    Small diffs (<= 60 lines and <= 3 files) collapse into 1 grouped reviewer; medium diffs
    (<= 150 lines and <= 5 files) split into 2 groups; larger diffs or --full keep 1 subagent per
    dimension. Each group still writes separate findings-<dim>.json files so findings.py is
    unchanged.
    """
    diff_lines = count_diff_lines(patch)
    review_files = len(changed)
    skip_dimensions: list[str] = []
    if not force_full:
        has_perf_lead = any(item.get("dimension") == "performance" for item in leads)
        touches_sql_file = any(
            p.endswith(".sql") or MIGRATION.search(p)
            for _, old, new in changed for p in (old, new)
        )
        has_perf_code = any(
            PERF_DIFF_HINT.search(line[1:])
            for line in patch.splitlines()
            if line[:1] in "+-" and not line.startswith(("+++", "---"))
        )
        if not (has_perf_lead or touches_sql_file or has_perf_code):
            skip_dimensions.append("performance")

    active_dims = [d for d in CORE_DIMENSIONS if d not in skip_dimensions]
    if force_full or diff_lines > 150 or review_files > 5:
        mode = "standard"
        groups = [[d] for d in active_dims]
    elif diff_lines <= 60 and review_files <= 3:
        mode = "compact"
        groups = [active_dims] if active_dims else []
    else:
        mode = "compact"
        g1 = [d for d in ("uptime", "correctness", "performance") if d in active_dims]
        g2 = [d for d in ("logging", "design") if d in active_dims]
        groups = [g for g in (g1, g2) if g]

    return {
        "review_diff_lines": diff_lines,
        "review_mode": mode,
        "review_groups": groups,
        "skip_dimensions": skip_dimensions,
    }


def list_preserved_artifacts(bundle: str) -> list[str]:
    """List reusable review artifacts already present in a resumed unfinished round directory."""
    found = []
    if not os.path.isdir(bundle):
        return found
    for name in sorted(os.listdir(bundle)):
        path = os.path.join(bundle, name)
        if name == "checks.txt" and checks_text_passed(read_file(path) or ""):
            found.append(name)
        elif name in ("pr.md", "known-flaws.json", "changed-coverage.json", "changed-coverage.md"):
            found.append(name)
        elif re.fullmatch(r"(?:findings|flaws|dismissed)-[a-z0-9-]+\.json", name):
            found.append(name)
    verify_dir = os.path.join(bundle, "verify")
    if os.path.isdir(verify_dir):
        for name in sorted(os.listdir(verify_dir)):
            if name.endswith(".json"):
                found.append(f"verify/{name}")
    return found


def record_bundle_checks(bundle: str, state_dir: str | None = None) -> dict | None:
    """Save a bundle's passing checks.txt into verified-checks/ so future rounds on the same tree
    reuse it automatically."""
    target = load_json(os.path.join(bundle, "target.json"), None)
    checks_text = read_file(os.path.join(bundle, "checks.txt"))
    if not target or not checks_text or not checks_text_passed(checks_text):
        return None
    if target.get("coverage"):
        return None
    # state_dir is the parent of <branch-state>/round-N unless passed explicitly
    resolved_state_dir = state_dir or os.path.dirname(os.path.dirname(os.path.abspath(bundle)))
    tree = target.get("tree")
    merge_base = target.get("merge_base")
    kind = target.get("kind")
    scope = target.get("test_scope")
    if not (tree and merge_base and kind and isinstance(scope, dict)):
        return None
    sql = bool(target.get("checks_touches_sql", target.get("touches_sql", False)))
    manifests = bool(target.get("checks_touches_manifests", target.get("touches_manifests", False)))
    rust_files = list(target.get("checks_rust_files", []))
    return save_verified_checks(
        resolved_state_dir,
        tree=tree,
        merge_base=merge_base,
        kind=kind,
        scope=scope,
        sql=sql,
        manifests=manifests,
        rust_files=rust_files,
        checks_text=checks_text,
        head=target.get("head"),
    )


def run_verify(repo: str, state_dir: str, kind: str, tree: str, merge_base: str, head: str,
               exec_prefix: str | None, scope: dict, packages: dict, touches_sql: bool,
               touches_manifests: bool, rust_files: list[str], no_cache: bool,
               changed_files: list[str] | None = None, deleted_files: list[str] | None = None) -> int:
    """Run checks.sh for the current worktree and record a verified check entry when all steps pass."""
    if not exec_prefix:
        print(json.dumps({"ok": False, "error": "no dev service found; pass --exec"}, indent=2))
        return 1
    if not no_cache:
        hit = lookup_verified_checks(state_dir, tree, merge_base, kind, [scope],
                                     touches_sql, touches_manifests, rust_files)
        if hit:
            print(json.dumps({
                "ok": True, "cached": True, "tree": tree, "merge_base": merge_base, "head": head,
                "scope": scope, "verified_at": hit["verified_at"], "checks_txt": hit["checks_txt"],
            }, indent=2))
            return 0
    with tempfile.TemporaryDirectory(prefix="ace-verify-") as tmp:
        script_path = os.path.join(tmp, "checks.sh")
        with open(script_path, "w", encoding="utf-8") as fp:
            fp.write(checks_script(repo, tmp, 0, exec_prefix, scope, packages,
                                   touches_sql, touches_manifests, False, rust_files, changed_files,
                                   deleted_files))
        proc = subprocess.run(["sh", script_path], cwd=repo, capture_output=True, text=True, errors="replace")
        checks_text = proc.stdout + (f"\n{proc.stderr}" if proc.stderr else "")
    passed = checks_text_passed(checks_text)
    if passed:
        saved = save_verified_checks(state_dir, tree, merge_base, kind, scope,
                                     touches_sql, touches_manifests, rust_files, checks_text, head=head)
        print(json.dumps({
            "ok": True, "cached": False, "tree": tree, "merge_base": merge_base, "head": head,
            "scope": scope, "verified_at": saved["verified_at"] if saved else None,
            "checks_txt": saved["checks_txt"] if saved else None,
        }, indent=2))
        return 0
    fail_dir = os.path.join(state_dir, "verified-checks")
    os.makedirs(fail_dir, exist_ok=True)
    fail_log = os.path.join(fail_dir, f"last-failed-{tree[:12]}.txt")
    with open(fail_log, "w", encoding="utf-8") as fp:
        fp.write(checks_text)
    exits = dict(re.findall(r"(?m)^exit\[([^\]]+)\]=(\d+)", checks_text))
    print(json.dumps({
        "ok": False, "cached": False, "tree": tree, "merge_base": merge_base, "head": head,
        "scope": scope, "exits": exits, "checks_txt": fail_log,
    }, indent=2))
    return 1


# --- main -----------------------------------------------------------------------------


def write(out: str, name: str, content) -> None:
    with open(os.path.join(out, name), "w") as fp:
        if isinstance(content, str):
            fp.write(content)
        else:
            json.dump(content, fp, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--list", action="store_true", help="list the ace-rs checkout and its worktrees with their state")
    parser.add_argument("--repo", default=None, help="the repo under review (default: the ace-rs checkout this script is in)")
    parser.add_argument("--base", help="base ref (default: origin/HEAD, main, master)")
    parser.add_argument("--range", help="explicit A..B range instead of merge-base..HEAD")
    parser.add_argument("--full", action="store_true", help="review the whole change, not only what changed since the last round")
    parser.add_argument("--coverage", action="store_true",
                        help=f"add an instrumented run of the tests in scope to checks.sh, for changed-line coverage (needs {COVERAGE_MIN_FREE_GB} GB free on Docker's disk)")
    parser.add_argument("--exec", dest="exec_prefix", help="how to run a command in the repo's dev container (default: docker compose exec -T -e CI=true dev, when its Compose file has a dev service)")
    parser.add_argument("--state-dir", default=None, help="where rounds go (default: local/ace-review in the ace-rs checkout)")
    parser.add_argument("--check", action="store_true",
                        help="print what the mechanical checks find in the lines the change adds, with their fixes; write no bundle")
    parser.add_argument("--verify", action="store_true",
                        help="run the generated checks.sh for this worktree and cache the passing result for /ace-review reuse")
    parser.add_argument("--record-checks", metavar="BUNDLE", default=None,
                        help="record a finished bundle's passing checks.txt into verified-checks/ and exit")
    parser.add_argument("--resume", action="store_true",
                        help="resume an unfinished round when (tree, merge_base) match, preserving checks.txt and findings-*.json")
    parser.add_argument("--no-cache", action="store_true",
                        help="ignore cached verified checks and run checks.sh fresh")
    args = parser.parse_args()

    if args.list:
        list_repos()
        return
    if args.record_checks:
        saved = record_bundle_checks(args.record_checks, args.state_dir)
        print(json.dumps({"ok": bool(saved), "recorded": saved}, indent=2))
        sys.exit(0 if saved else 1)
    if args.base and args.range:
        parser.error("--base and --range don't go together")

    ace_rs = ace_rs_checkout()
    repo = toplevel(args.repo or ace_rs)
    if args.repo and os.path.abspath(args.repo) != repo:
        sys.exit(f"{os.path.abspath(args.repo)} is not a repo's top level (it is inside {repo})")

    if args.range:
        start, _, end = args.range.partition("..")
        merge_base = git(repo, "merge-base", start, end or "HEAD").strip()
        head = git(repo, "rev-parse", end or "HEAD").strip()
        base = rules_rev = start
        include_worktree = False
        tree = git(repo, "rev-parse", f"{head}^{{tree}}").strip()
    else:
        base = rules_rev = args.base or detect_base(repo)
        if not base:
            sys.exit(f"no base branch found in {repo}; pass --base")
        merge_base = git(repo, "merge-base", base, "HEAD").strip()
        head = git(repo, "rev-parse", "HEAD").strip()
        include_worktree = True
        tree = snapshot_tree(repo)
    branch = git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()

    @functools.lru_cache(maxsize=None)
    def head_text(path: str) -> str | None:
        if not include_worktree:
            return show(repo, head, path)
        return read_file(os.path.join(repo, path))

    tree_files = git(repo, "ls-tree", "-r", "--name-only", tree).splitlines()
    packages = workspace(tree_files, head_text)
    kind = "ace-rs" if "ace-core" in packages and "ace-sdk" in packages else "site"

    # diffing against the snapshot tree takes in uncommitted and untracked work
    diff = git(repo, "diff", *DIFF_FLAGS, merge_base, tree)
    changed: list[tuple[str, str, str]] = []
    for line in git(repo, "diff", *DIFF_FLAGS, "--name-status", merge_base, tree).splitlines():
        parts = [unquote(p) for p in line.split("\t")]
        changed.append((parts[0], parts[1], parts[-1]))
    if args.check:
        sys.exit(check(repo, tree, merge_base, base, changed, diff, head_text, packages))

    state_dir = args.state_dir or os.path.join(ace_rs, "local", "ace-review")
    changed_paths = {p for _, old, new in changed for p in (old, new)}
    full_scope = test_scope(changed, packages)
    touches_sql = any(MIGRATION.search(p) or p.startswith(".sqlx/") for p in changed_paths) or any(
        re.search(r"\bquery(?:_as|_scalar|_file|_file_as)?!\(", line) for line in diff.splitlines()
        if line[:1] in "+-" and not line.startswith(("+++", "---")))
    touches_manifests = any(p == "Cargo.toml" or p.endswith("/Cargo.toml") for p in changed_paths)
    exec_prefix = args.exec_prefix or dev_exec(repo)
    rust_files = sorted(p for status, _, p in changed if status[0] != "D" and p.endswith(".rs"))
    kept_files = sorted(p for status, _, p in changed if status[0] != "D")
    deleted_files = sorted({old for status, old, _ in changed if status[0] in "DR"})

    if args.verify:
        sys.exit(run_verify(repo, state_dir, kind, tree, merge_base, head, exec_prefix,
                            full_scope, packages, touches_sql, touches_manifests, rust_files, args.no_cache,
                            kept_files, deleted_files))

    label = f"range-{args.range}" if args.range else (branch if branch != "HEAD" else head[:12])
    state = os.path.join(state_dir, safe_name(f"{os.path.basename(repo)}-{label}"))
    number, out, previous_dir, resumed = next_round(
        state, resume=args.resume, tree=tree, merge_base=merge_base, force_full=args.full)
    previous_target = load_json(os.path.join(previous_dir, "target.json"), {}) if previous_dir else {}

    write(out, "diff.patch", diff)
    write(out, "stat.txt", git(repo, "diff", *DIFF_FLAGS, "--stat", merge_base, tree))
    write(out, "log.txt", git(repo, "log", "--no-merges", "--format=--- %h %an%n%B", f"{merge_base}..{head}"))
    write(out, "files.txt", "".join(f"{status}\t{path}\n" for status, _, path in changed))

    dinfo = compute_delta(repo, previous_target, merge_base, tree, changed_paths, args.full)
    delta = dinfo["delta"]
    rebased = dinfo["rebased"]
    rebased_overlap = dinfo["rebased_overlap"]
    rebased_conflicts = dinfo["rebased_conflicts"]
    delta_reason = dinfo["delta_reason"]
    delta_diff = dinfo["delta_diff"]
    delta_changed = dinfo["delta_changed"]
    unchanged = dinfo["unchanged"]
    if delta:
        write(out, "delta.patch", delta_diff)
        write(out, "delta-files.txt", dinfo["delta_files"])

    scope, checks_scope_kind, full_checks_base = select_checks_scope(
        full_scope, packages, delta, rebased, delta_changed, merge_base, previous_dir, previous_target)
    if checks_scope_kind == "delta":
        delta_paths = {p for _, old, new in delta_changed for p in (old, new)}
        checks_sql = any(MIGRATION.search(p) or p.startswith(".sqlx/") for p in delta_paths) or any(
            re.search(r"\bquery(?:_as|_scalar|_file|_file_as)?!\(", line) for line in delta_diff.splitlines()
            if line[:1] in "+-" and not line.startswith(("+++", "---")))
        checks_manifests = any(p == "Cargo.toml" or p.endswith("/Cargo.toml") for p in delta_paths)
        checks_rust = sorted(p for status, _, p in delta_changed if status[0] != "D" and p.endswith(".rs"))
    else:
        checks_sql = touches_sql
        checks_manifests = touches_manifests
        checks_rust = rust_files
    # A repository without Cargo runs its site checks over the whole change, never a fix round's
    # delta: the verified-checks cache keys on the package scope, which is empty for both, so a
    # delta's pass would otherwise be reused as the whole change's.
    checks_files, checks_deleted = kept_files, deleted_files

    # a range of commits that aren't checked out can't be tested where they'd run
    testable = include_worktree or head == git(repo, "rev-parse", "HEAD").strip()
    checks_reused = False
    checks_verified_at = None
    if exec_prefix and testable:
        write(out, "checks.sh", checks_script(repo, out, number, exec_prefix, scope, packages, checks_sql,
                                              checks_manifests, args.coverage, checks_rust, checks_files,
                                              checks_deleted))
        existing_checks_path = os.path.join(out, "checks.txt")
        if resumed and not args.coverage and not args.no_cache:
            existing_checks = read_file(existing_checks_path) or ""
            if checks_text_passed(existing_checks):
                saved = save_verified_checks(
                    state_dir, tree, merge_base, kind, scope,
                    checks_sql, checks_manifests, checks_rust, existing_checks, head=head,
                )
                checks_reused = True
                checks_verified_at = saved["verified_at"] if saved else None
        if not checks_reused and not args.coverage and not args.no_cache:
            # Accept an exact match for this round's scope or a verified full-scope run on the same tree.
            hit = lookup_verified_checks(state_dir, tree, merge_base, kind, [scope],
                                         checks_sql, checks_manifests, checks_rust)
            if not hit and checks_scope_kind == "delta":
                hit = lookup_verified_checks(state_dir, tree, merge_base, kind, [full_scope],
                                             touches_sql, touches_manifests, rust_files)
            if hit:
                header = f"# reused verified checks for tree {tree[:12]} (verified {hit['verified_at']})\n"
                write(out, "checks.txt", header + hit["checks_text"])
                checks_reused = True
                checks_verified_at = hit["verified_at"]

    rule_names, rule_patch = rule_changes(repo, kind, merge_base, changed_paths, head_text)
    digest = hashlib.sha256(rule_patch.encode()).hexdigest()[:16] if rule_patch else None
    previous, rule_answers, history = build_previous(state)
    rule_status = rule_answers.get(digest, "pending") if digest else "none"
    accepted = read_rules(head_text)[1] if rule_status == "accepted" else None
    tags = pinned_tags(tree_files, head_text) if kind == "site" else []
    rules_sources = snapshot_rules(ace_rs, repo, kind, rules_rev, out, tags, accepted)
    if rule_patch:
        write(out, "rule-changes.patch", rule_patch)
    related = related_docs(repo, rules_rev, changed_paths)
    if related:
        write(out, "related-docs.txt", related)
    if previous_dir:
        write(out, "previous.json", previous)

    # in a delta round, only what changed since the last round can produce a new lead
    full_added = added_lines(diff)
    leads, wall_clock_skipped = find_leads(repo, tree, merge_base, base, changed, head_text, packages, diff,
                                           full_added, added_lines(delta_diff) if delta else full_added, out)
    write(out, "leads.json", leads)
    fanout = plan_review_fanout(
        delta_diff if delta else diff,
        delta_changed if delta else changed,
        leads,
        args.full,
    )
    existing_artifacts = list_preserved_artifacts(out) if resumed else []

    target = {
        "repo": repo,
        "kind": kind,
        "bundle": out,
        "round": number,
        "resumed": resumed,
        "existing_artifacts": existing_artifacts,
        "base": base,
        "merge_base": merge_base,
        "head": head,
        "tree": tree,
        "branch": branch,
        "includes_uncommitted": include_worktree,
        "previous_round": int(os.path.basename(previous_dir).removeprefix("round-")) if previous_dir else None,
        "unchanged": unchanged,
        "delta": delta,
        "rebased": rebased,
        "rebased_overlap": rebased_overlap,
        "rebased_conflicts": rebased_conflicts,
        "delta_reason": delta_reason,
        "history": history,
        "rules": rules_sources,
        "pinned_tags": tags,
        "rule_changes": rule_names,
        "rule_changes_digest": digest,
        "rule_changes_status": rule_status,
        "changed_files": len(changed),
        "review_diff_lines": fanout["review_diff_lines"],
        "review_mode": fanout["review_mode"],
        "review_groups": fanout["review_groups"],
        "skip_dimensions": fanout["skip_dimensions"],
        "test_scope": scope,
        "full_test_scope": full_scope,
        "checks_scope_kind": checks_scope_kind,
        "full_checks_base": full_checks_base,
        "checks": ("checks.sh" if exec_prefix and testable else
                   "none: the range isn't checked out" if exec_prefix else "none: no dev service found; pass --exec"),
        "checks_reused": checks_reused,
        "checks_verified_at": checks_verified_at,
        "checks_touches_sql": checks_sql,
        "checks_touches_manifests": checks_manifests,
        "checks_rust_files": checks_rust,
        "dev_exec": exec_prefix,
        "coverage": bool(args.coverage and exec_prefix and testable and (scope["packages"] or scope["workspace"])),
        "leads": len(leads),
        "wall_clock_leads": f"missing: {wall_clock_skipped}" if wall_clock_skipped else "ok",
        "touches_sql": touches_sql,
        "touches_manifests": touches_manifests,
        "touches_migrations": sorted(p for p in changed_paths if MIGRATION.search(p)),
    }
    write(out, "target.json", target)
    print(json.dumps(target, indent=2))


if __name__ == "__main__":
    main()
