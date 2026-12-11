#!/usr/bin/env python3
"""Mechanical state, worktree, git, GitHub and Azure DevOps operations for /factory in ace-rs.

Runs on the host with python3 (standard library only), where gh, az and docker are logged in.
Every command prints JSON and exits 0 on success, 1 on refusal or error.

    factory.py doctor                               check tools, containers, site workspaces, denylists, labels
    factory.py models                               resolve harness-agnostic model tiers and per-task assignments
    factory.py labels                               create the factory:* labels in ace-rs if missing
    factory.py ready [--max-concurrent N]           list open tickets labeled factory:ready, stale promoted PRs, active slots and crate overlaps
    factory.py stale [--requeue]                    list open promoted factory/* PRs with base conflicts or migration collisions (optionally add factory:ready)
    factory.py ticket TICKET                        read one ticket (N for GitHub, ado:N for Azure DevOps)
    factory.py state TICKET                         what to run next for TICKET, from live tracker state
    factory.py claim TICKET [--max-concurrent N] [--force]
                                                    move TICKET to factory:in-progress and assign to me (enforces concurrency cap)
    factory.py release TICKET --to STATE [--body-file F] [--repo NAME]
                                                    move TICKET to needs-info, needs-human or ready
    factory.py worktree TICKET [--slug S] [--repo NAME ...] [--internal NAME ...]
                                                    create or reuse worktree(s) and print dev_exec commands
    factory.py worktree-remove TICKET [--repo NAME] [--discard]
                                                    remove TICKET's worktree(s) if clean and pushed (--discard requires --repo)
    factory.py base-check TICKET [--repo NAME]      whether the base branch moved under the patch
    factory.py checks TICKET --repo NAME            run a site workspace's configured checks in its dev container
    factory.py verify TICKET [--repo NAME] [--no-cache]
                                                    run /ace-review's checks.sh under the build lock and cache the passing result for review reuse
    factory.py push TICKET [--repo NAME]            check public text (for ace-rs) and force-with-lease push
    factory.py pr-create TICKET --title T --body-file F [--repo NAME]
                                                    open a draft PR (public-text checked for ace-rs)
    factory.py pr-body TICKET --body-file F [--repo NAME]
                                                    replace a draft PR's body
    factory.py pr-asset TICKET --file PATH [--name NAME] [--alt TEXT] [--repo NAME]
                                                    upload a PR screenshot or GIF and print its URL and Markdown
    factory.py pr-draft TICKET [--repo NAME]        convert a ready PR back to draft before rebasing
    factory.py pr-labels TICKET [--repo NAME] [--add L ...] [--remove L ...]
                                                    list or update a PR's labels (never factory:*)
    factory.py comment TICKET --kind K (--repo NAME | --on-ticket) --body-file F
                                                    post a marked comment (reply, question, stop, note, rebase)
    factory.py comments TICKET [--repo NAME]        list human comments since the last factory reply
    factory.py post-review TICKET --bundle DIR [--repo NAME]
                                                    post an /ace-review round's report + marker on its PR
    factory.py backlog TICKET --bundle DIR [--repo NAME]
                                                    list pre-existing findings and new design flaws + similar issues
    factory.py file-backlog TICKET --bundle DIR [--repo NAME]
                                                    file or record each backlog candidate from $B/backlog.json
    factory.py promote TICKET                       mark all open draft PRs ready for review
    factory.py issue-create --title T --body-file F [--repo NAME] [--type TYPE] [--dedupe TEXT] [--label L ...]
                                                    file an issue in ace-rs (public-text checked) or a site workspace's configured tracker
    factory.py retro-data [--since ISO] [--mark]    merged ace-rs factory PRs since the last retro
    factory.py handoff FILE                         validate a task's handoff JSON against live state
"""

import argparse
import base64
import fnmatch
import html
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import public_text

REVIEW_SCRIPTS = os.path.normpath(os.path.join(HERE, "..", "..", "ace-review", "scripts"))
sys.path.insert(0, REVIEW_SCRIPTS)
import findings

CORE = "ace-rs"
CONFIG = os.path.join(".factory", "config.toml")
TIMEOUT = 120
CHECK_TIMEOUT = 1800
BUILD_LOCK_PATH = "/workspace/target/.ace-build.lock"
BUILD_LOCK_TIMEOUT = 1800
DEFAULT_MAX_CONCURRENT = 3
HOST_FD_MIN_FREE = 15000
HOST_FD_RECOMMENDED_MAX = 262144
CRATE_RE = re.compile(r"\b(ace(?:-[a-z0-9]+)+)\b")
NON_CRATE_NAMES = frozenset({"ace-rs", "ace-review", "ace-ai"})
FILE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])((?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.(?:rs|sql|js|ts|py|ya?ml|toml|tf))\b"
)
FILE_NAME_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([A-Za-z0-9][A-Za-z0-9_.-]*\.(?:rs|sql|js|ts|py|ya?ml|toml|tf))\b"
)
GENERIC_FILE_NAMES = frozenset({
    "lib.rs", "mod.rs", "main.rs", "cargo.toml", "compose.yaml", "compose.yml",
    "settings.toml", "models.toml", "config.toml",
})
MIGRATION_HINT_RE = re.compile(
    r"(?i)(?:migrations/\d|_migrations\b|\bnew migration\b|\bmigration\s+\d{3,4}\b|"
    r"\badd(?:s|ing)?\s+(?:a\s+)?(?:nullable\s+|new\s+)?(?:[a-z0-9_.]+\s+){0,2}(?:column|table|index|migration)\b|"
    r"\b(?:CREATE|ALTER)\s+(?:TABLE|INDEX)\b|\bADD\s+COLUMN\b)"
)
MAX_ROUNDS = 4
MAX_REBASES = 3
ADO_API = "7.1"
# az devops invoke parses "<major>.<minor>-preview.<rev>" by stripping "-preview" and calling float(),
# which fails with "could not convert string to float: '7.1.4'". Omit the preview revision number.
ADO_COMMENTS_API = f"{ADO_API}-preview"
# Microsoft's well-known Azure DevOps AAD resource ID for `az rest`.
ADO_AAD_RESOURCE = "499b84ac-1321-427f-aa17-267ca6975798"
ADO_DESCRIPTION_LIMIT = 4000
ADO_CLOSED_STATES = ("Closed", "Done", "Removed", "Resolved")

PR_ASSETS_TAG = "pr-assets"
PR_ASSETS_TITLE = "PR visual assets"
PR_ASSETS_NOTES = "Screenshots and GIFs embedded in pull request descriptions. Not a software release."
PR_ASSET_MAX_BYTES = 10 * 1024 * 1024
PR_ASSET_EXTENSIONS = frozenset({".png", ".gif", ".jpg", ".jpeg", ".webp"})

READY = "factory:ready"
IN_PROGRESS = "factory:in-progress"
NEEDS_INFO = "factory:needs-info"
NEEDS_HUMAN = "factory:needs-human"

LABELS = {
    READY: ("0e8a16", "Ticket is ready for /factory to build"),
    IN_PROGRESS: ("1d76db", "/factory is actively working this ticket"),
    NEEDS_INFO: ("fbca04", "/factory asked a question on the ticket and is waiting for an answer"),
    NEEDS_HUMAN: ("d93f0b", "/factory stopped and needs a human decision"),
}
STOP_LABELS = {"needs-info": NEEDS_INFO, "needs-human": NEEDS_HUMAN, "ready": READY}
TASKS = ("implement", "review", "rework", "rebase", "promote", "retro")
NEXT_STATES = ("implement", "review", "rework", "rebase", "promote", "done", "needs-info", "needs-human", "blocked", "not-ready")
VERDICTS = ("ship", "fix-first", "rework")
KINDS = ("review", "reply", "question", "stop", "note", "rebase")
MIGRATION = re.compile(r"(^|/)migrations/(\d+)_[^/]+\.sql$")

FLAW_LABEL = "design flaw"
DIMENSION_LABELS = {"logging": "logging", "performance": "performance", "tests": "tests"}
BACKLOG_TAG = "factory:backlog"
SIMILAR_LIMIT = 15

MARKER_RE = re.compile(r"<!--\s*factory:(\w+)\s+(\{.*?\})\s*-->", re.DOTALL)


class FactoryError(RuntimeError):
    """A refusal or command failure that prints as clean JSON."""


# ---------------------------------------------------------------- subprocess helpers

def run(cmd: list[str], cwd: str | None = None, stdin: str | None = None,
        check: bool = True, timeout: int = TIMEOUT) -> str:
    try:
        result = subprocess.run(cmd, cwd=cwd, input=stdin, capture_output=True, text=True,
                                errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise FactoryError(f"{cmd[0]} failed: {e}") from e
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise FactoryError(f"{' '.join(cmd[:4])} failed (exit {result.returncode}): {detail}")
    return result.stdout


def git(repo: str, *args: str, check: bool = True) -> str:
    return run(["git", "-C", repo, *args], check=check)


def gh(cwd: str, *args: str, stdin: str | None = None) -> str:
    return run(["gh", *args], cwd=cwd, stdin=stdin)


def az(*args: str):
    out = run(["az", *args, "--output", "json"])
    return json.loads(out) if out.strip() else None


def read_body(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as fp:
            return fp.read().strip()
    except OSError as e:
        raise FactoryError(f"cannot read {path}: {e}") from e


def marker(kind: str, data: dict) -> str:
    return f"<!-- factory:{kind} {json.dumps(data, sort_keys=True, separators=(',', ':'))} -->"


def parse_marker(body: str) -> tuple[str | None, dict]:
    matches = list(MARKER_RE.finditer(body or ""))
    if not matches:
        return None, {}
    kind, raw = matches[-1].group(1), matches[-1].group(2)
    try:
        return kind, json.loads(raw)
    except json.JSONDecodeError:
        return None, {}


# ---------------------------------------------------------------- repos and context

def main_checkout() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    common = git(here, "rev-parse", "--git-common-dir").strip()
    common = common if os.path.isabs(common) else os.path.normpath(os.path.join(here, common))
    if os.path.basename(common) == ".git":
        return os.path.dirname(common)
    return git(here, "rev-parse", "--show-toplevel").strip()


def github_slug(repo: str) -> str:
    url = git(repo, "remote", "get-url", "origin").strip()
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
    if not match:
        raise FactoryError(f"origin of {repo} is not a GitHub URL: {url}")
    return match.group(1)


def base_branch(repo: str) -> str:
    ref = git(repo, "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD", check=False).strip()
    if ref.startswith("refs/remotes/origin/"):
        return ref.removeprefix("refs/remotes/origin/")
    for candidate in ("main", "master"):
        if git(repo, "rev-parse", "--verify", "--quiet", f"origin/{candidate}", check=False).strip():
            return candidate
    return "main"


def load_site_config(repo_path: str) -> dict | None:
    path = os.path.join(repo_path, CONFIG)
    if not os.path.exists(path):
        return None
    try:
        with open(path, "rb") as fp:
            return tomllib.load(fp)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise FactoryError(f"cannot read {path}: {e}") from e


def discover_repos(main: str) -> dict[str, dict]:
    repos: dict[str, dict] = {
        CORE: {
            "name": CORE,
            "path": main,
            "public": True,
            "host": "github",
            "slug": github_slug(main),
            "config": {},
        }
    }
    for name, path in sorted(public_text.site_repos(main).items()):
        cfg = load_site_config(path)
        if cfg is None:
            continue
        if "azure_devops" in cfg:
            host = "azure-devops"
            slug = None
        elif "github" in cfg:
            host = "github"
            slug = cfg["github"].get("repo") or github_slug(path)
        else:
            host = "git"
            slug = None
        entry = {
            "name": name,
            "path": path,
            "public": False,
            "host": host,
            "config": cfg,
        }
        if slug:
            entry["slug"] = slug
        repos[name] = entry
    return repos


def ado_args(repo: dict) -> list[str]:
    org = repo["config"]["azure_devops"]["organization"]
    return ["--organization", org]


def ado_repo_for_ticket(repos: dict[str, dict]) -> dict:
    for repo in repos.values():
        if repo["host"] == "azure-devops":
            return repo
    raise FactoryError("no site workspace with [azure_devops] in .factory/config.toml is listed in .site-workspaces")


def ado_me(repo: dict) -> str:
    # Azure CLI user or PAT identity
    try:
        account = az("account", "show")
        if account and account.get("user", {}).get("name"):
            return account["user"]["name"]
    except FactoryError:
        pass
    profile = az("devops", "invoke", *ado_args(repo), "--area", "Location", "--resource", "connectionData",
                 "--api-version", ADO_API)
    user = (profile or {}).get("authenticatedUser", {})
    return user.get("providerDisplayName") or user.get("properties", {}).get("Account", {}).get("$value") or "me"


def gh_me(main: str) -> str:
    return gh(main, "api", "user", "--jq", ".login").strip()


def compose_file(repo_path: str) -> str | None:
    for name in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
        path = os.path.join(repo_path, name)
        if os.path.isfile(path):
            return path
    return None


def has_dev_service(repo_path: str) -> bool:
    path = compose_file(repo_path)
    if not path:
        return False
    with open(path, encoding="utf-8", errors="replace") as fp:
        return re.search(r"(?m)^  dev:\s*$", fp.read()) is not None


def dev_running(repo_path: str) -> bool:
    if not has_dev_service(repo_path):
        return False
    result = subprocess.run(["docker", "compose", "exec", "-T", "dev", "true"],
                            cwd=repo_path, capture_output=True, text=True, timeout=30)
    return result.returncode == 0


def dev_git_version(repo_path: str) -> str:
    if not has_dev_service(repo_path):
        return ""
    result = subprocess.run(["docker", "compose", "exec", "-T", "dev", "git", "--version"],
                            cwd=repo_path, capture_output=True, text=True, timeout=30)
    return result.stdout.strip() if result.returncode == 0 else ""


def dev_container_mounts(repo_path: str) -> list[tuple[str, str]] | None:
    """(host_source, container_dest) bind mounts of repo_path's running dev container, or None."""
    if not has_dev_service(repo_path):
        return None
    cid = run(["docker", "compose", "ps", "-q", "dev"], cwd=repo_path, check=False).strip()
    if not cid:
        return None
    info = json.loads(run(["docker", "inspect", cid]))
    mounts = []
    for m in info[0].get("Mounts", []):
        if m.get("Type") == "bind" and m.get("Source") and m.get("Destination"):
            mounts.append((os.path.realpath(m["Source"]), m["Destination"]))
    return mounts


def in_container(host_path: str, mounts: list[tuple[str, str]]) -> str | None:
    real = os.path.realpath(host_path)
    best: tuple[int, str] | None = None
    for src, dst in mounts:
        if real == src:
            cand = (len(src), dst)
        elif real.startswith(src + os.sep):
            rel = os.path.relpath(real, src).replace(os.sep, "/")
            cand = (len(src), dst.rstrip("/") + "/" + rel)
        else:
            continue
        if best is None or cand[0] > best[0]:
            best = cand
    return best[1] if best else None


def build_lock_timeout() -> int:
    raw = os.environ.get("ACE_RS_BUILD_LOCK_TIMEOUT")
    if not raw:
        return BUILD_LOCK_TIMEOUT
    try:
        value = int(raw)
    except ValueError as e:
        raise FactoryError(f"ACE_RS_BUILD_LOCK_TIMEOUT must be a positive integer, got {raw!r}") from e
    if value <= 0:
        raise FactoryError(f"ACE_RS_BUILD_LOCK_TIMEOUT must be positive, got {value}")
    return value


def parse_slot_description(text: str) -> dict:
    """Parse key=value tokens from `tools/dev-build-slot --describe`."""
    out: dict = {}
    for tok in text.strip().split():
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        out[k] = int(v) if v.isdigit() else v
    return out


def detect_build_slots(repo_main: str) -> dict:
    """Query tools/dev-build-slot --describe inside dev to get live dynamic slot capacity."""
    slot_script = os.path.join(repo_main, "tools", "dev-build-slot")
    if not (os.path.isfile(slot_script) and has_dev_service(repo_main)):
        return {"slots": 1, "source": "default"}
    cmd = ["docker", "compose", "exec", "-T"]
    for var in ("ACE_RS_BUILD_SLOTS", "ACE_RS_BUILD_SLOTS_MAX",
                "ACE_RS_BUILD_SLOT_RESERVE_GB", "ACE_RS_BUILD_SLOT_SIZE_GB",
                "ACE_RS_TARGET_CAP_GB"):
        if val := os.environ.get(var):
            cmd.extend(["-e", f"{var}={val}"])
    cmd.extend(["dev", "sh", "/workspace/tools/dev-build-slot", "--describe"])
    try:
        res = subprocess.run(cmd, cwd=repo_main, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return {"slots": 1, "source": "default"}
    if res.returncode != 0:
        return {"slots": 1, "source": "default"}
    parsed = parse_slot_description(res.stdout)
    slots = parsed.get("slots")
    if not isinstance(slots, int) or slots < 1:
        return {"slots": 1, "source": "default"}
    return {**parsed, "slots": slots, "source": "dev-build-slot"}


def max_concurrent_runs(override: int | None = None, repo_main: str | None = None) -> int:
    if override is not None:
        if override <= 0:
            raise FactoryError(f"--max-concurrent must be positive, got {override}")
        return override
    raw = os.environ.get("ACE_RS_FACTORY_MAX_CONCURRENT")
    if raw:
        try:
            value = int(raw)
        except ValueError as e:
            raise FactoryError(f"ACE_RS_FACTORY_MAX_CONCURRENT must be a positive integer, got {raw!r}") from e
        if value <= 0:
            raise FactoryError(f"ACE_RS_FACTORY_MAX_CONCURRENT must be positive, got {value}")
        return value
    if repo_main:
        slots = detect_build_slots(repo_main).get("slots", 1)
        return max(DEFAULT_MAX_CONCURRENT, int(slots) + 2)
    return DEFAULT_MAX_CONCURRENT


def dev_exec_for(repo_main: str, worktree_path: str) -> tuple[str | None, str | None]:
    """Return (container_path, dev_exec_prefix) for running commands in worktree_path via repo_main's dev container.

    Wraps commands with a bounded flock on /workspace/target/.ace-build.lock so concurrent
    worktrees sharing the dev container serialize Cargo builds cleanly without polling or
    overwriting each other's target artifacts mid-command.
    """
    cf = compose_file(repo_main)
    if not cf or not has_dev_service(repo_main):
        return None, None
    mounts = dev_container_mounts(repo_main)
    cpath = in_container(worktree_path, mounts) if mounts else None
    if not cpath:
        # Predict /workspace/<rel> when worktree lives under repo_main (e.g. .claude/worktrees/...)
        real_main = os.path.realpath(repo_main)
        real_wt = os.path.realpath(worktree_path)
        if real_wt.startswith(real_main + os.sep):
            rel = os.path.relpath(real_wt, real_main).replace(os.sep, "/")
            cpath = f"/workspace/{rel}"
    if not cpath:
        return None, None
    timeout = build_lock_timeout()
    slot_script = os.path.join(repo_main, "tools", "dev-build-slot")
    extra_env = f"-e ACE_RS_BUILD_LOCK_TIMEOUT={timeout} "
    for var in ("ACE_RS_BUILD_SLOTS", "ACE_RS_BUILD_SLOTS_MAX",
                "ACE_RS_BUILD_SLOT_RESERVE_GB", "ACE_RS_BUILD_SLOT_SIZE_GB",
                "ACE_RS_TARGET_CAP_GB"):
        if val := os.environ.get(var):
            extra_env += f"-e {var}={shlex.quote(val)} "
    if os.path.isfile(slot_script):
        prefix = (f"docker compose -f {shlex.quote(cf)} exec -T -e CI=true "
                  f"{extra_env}-e CARGO_TARGET_DIR=/workspace/target -w {shlex.quote(cpath)} dev "
                  f"sh /workspace/tools/dev-build-slot")
    else:
        prefix = (f"docker compose -f {shlex.quote(cf)} exec -T -e CI=true "
                  f"-e CARGO_TARGET_DIR=/workspace/target -w {shlex.quote(cpath)} dev "
                  f"flock -w {timeout} {BUILD_LOCK_PATH}")
    return cpath, prefix


def worktree_root(repo_main: str) -> tuple[str, str]:
    """Where factory worktrees for repo_main live. Defaults to <repo>/.claude/worktrees, which
    is gitignored and mounted inside the repo's dev container at /workspace/.claude/worktrees."""
    env = os.environ.get("ACE_RS_FACTORY_WORKTREES")
    if env:
        return os.path.abspath(env), "ACE_RS_FACTORY_WORKTREES"
    return os.path.join(repo_main, ".claude", "worktrees"), "default (.claude/worktrees, mounted in dev)"


def parse_ticket(ref: str) -> dict:
    raw = str(ref).strip()
    if m := re.fullmatch(r"#?(\d+)", raw):
        num = int(m.group(1))
        return {"kind": "github", "id": num, "ref": str(num), "prefix": f"factory/{num}-"}
    if m := re.fullmatch(r"ado:(\d+)", raw, re.IGNORECASE):
        num = int(m.group(1))
        return {"kind": "ado", "id": num, "ref": f"ado:{num}", "prefix": f"factory/ado-{num}-"}
    raise FactoryError(f"ticket must be <number> (GitHub) or ado:<number> (Azure DevOps), got {ref!r}")


def worktree_name(ticket: dict, repo_name: str = CORE) -> str:
    base = f"factory-{ticket['id']}" if ticket["kind"] == "github" else f"factory-ado-{ticket['id']}"
    if os.environ.get("ACE_RS_FACTORY_WORKTREES"):
        return f"{repo_name}-{base}"
    return base


def slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return s[:40].strip("-") or "change"


class Context:
    def __init__(self) -> None:
        self.main = main_checkout()
        self.repos = discover_repos(self.main)
        self.slug = self.repos[CORE]["slug"]

    def read(self, ref: str) -> dict:
        return read_ticket(self, ref)

    def state(self, ref: str) -> dict:
        return ticket_state(self, ref)


# ---------------------------------------------------------------- public text guard

def required_denylists(ctx: Context) -> list[str]:
    """Every site workspace listed in .site-workspaces must have a valid denylist before public writes."""
    return sorted(public_text.site_repos(ctx.main))


def publish_text(ctx: Context, repo: dict, text: str) -> None:
    if not repo["public"]:
        return
    terms = public_text.load_terms(ctx.main, required_denylists(ctx))
    hits = public_text.scan(terms, text, "body")
    if hits:
        raise FactoryError("public-text check refused this text: " + public_text.format_hits(hits))


def check_public_range(main: str, repo_path: str, rev_range: str, branch: str, required: list[str]) -> None:
    terms = public_text.load_terms(main, required)
    hits = public_text.scan_range(terms, repo_path, rev_range, branch)
    if hits:
        raise FactoryError("public-text check refused this branch: " + public_text.format_hits(hits))


# ---------------------------------------------------------------- reading tickets and comments

def classify(comments: list[dict]) -> list[dict]:
    out = []
    for c in comments:
        kind, data = parse_marker(c.get("body", ""))
        role = "factory" if kind in KINDS else "human"
        out.append({**c, "role": role, "kind": kind, "data": data})
    return out


def gh_comments(main: str, slug: str, number: int, include_pr: bool = False) -> list[dict]:
    issue_comments = json.loads(gh(main, "api", f"repos/{slug}/issues/{number}/comments", "--paginate") or "[]")
    items = [{
        "id": c["id"],
        "author": (c.get("user") or {}).get("login", ""),
        "at": c.get("created_at", ""),
        "url": c.get("html_url", ""),
        "body": c.get("body", ""),
    } for c in issue_comments]
    if include_pr:
        review_comments = json.loads(gh(main, "api", f"repos/{slug}/pulls/{number}/comments", "--paginate") or "[]")
        for c in review_comments:
            items.append({
                "id": c["id"],
                "author": (c.get("user") or {}).get("login", ""),
                "at": c.get("created_at", ""),
                "url": c.get("html_url", ""),
                "body": f"`{c.get('path', '')}:{c.get('line') or c.get('original_line') or ''}`: {c.get('body', '')}",
            })
        reviews = json.loads(gh(main, "api", f"repos/{slug}/pulls/{number}/reviews", "--paginate") or "[]")
        for r in reviews:
            if (r.get("body") or "").strip():
                items.append({
                    "id": r["id"],
                    "author": (r.get("user") or {}).get("login", ""),
                    "at": r.get("submitted_at", ""),
                    "url": r.get("html_url", ""),
                    "body": r.get("body", ""),
                })
    items.sort(key=lambda x: x["at"])
    return items


def ado_work_item_comments(repo: dict, wi_id: int) -> list[dict]:
    ado = repo["config"]["azure_devops"]
    data = az("devops", "invoke", *ado_args(repo), "--area", "wit", "--resource", "comments",
              "--route-parameters", f"project={ado['project']}", f"workItemId={wi_id}",
              "--api-version", ADO_COMMENTS_API) or {}
    items = [{
        "id": c["id"],
        "author": (c.get("createdBy") or {}).get("uniqueName") or (c.get("createdBy") or {}).get("displayName", ""),
        "at": c.get("createdDate", ""),
        "url": "",
        "body": c.get("text", ""),
    } for c in data.get("comments", [])]
    items.sort(key=lambda x: x["at"])
    return items


def ado_pr_comments(repo: dict, pr_id: int) -> list[dict]:
    ado = repo["config"]["azure_devops"]
    data = az("devops", "invoke", *ado_args(repo), "--area", "git", "--resource", "pullRequestThreads",
              "--route-parameters", f"project={ado['project']}", f"repositoryId={ado['repository']}",
              f"pullRequestId={pr_id}", "--api-version", ADO_API) or {}
    items = []
    for thread in data.get("value", []):
        if thread.get("isDeleted"):
            continue
        for c in thread.get("comments", []):
            if c.get("isDeleted") or c.get("commentType") == "system":
                continue
            items.append({
                "id": c["id"],
                "author": (c.get("author") or {}).get("uniqueName") or (c.get("author") or {}).get("displayName", ""),
                "at": c.get("publishedDate", ""),
                "url": "",
                "body": c.get("content", ""),
            })
    items.sort(key=lambda x: x["at"])
    return items


def ado_patch_work_item(repo: dict, wi_id: int, patch: list[dict]) -> None:
    """Send a JSON Patch directly to Azure DevOps work item update.

    `az boards work-item update --fields System.Tags=...` always sends JSON Patch op="add", which
    appends tags instead of replacing them, and `az devops invoke --area wit --resource workItems`
    resolves to the create-by-type route (`${type}`) rather than update-by-id (`{id}`).
    """
    org = repo["config"]["azure_devops"]["organization"].rstrip("/")
    url = f"{org}/_apis/wit/workitems/{wi_id}?api-version={ADO_API}"
    pat = os.environ.get("AZURE_DEVOPS_EXT_PAT")
    if pat:
        token = base64.b64encode(f":{pat}".encode()).decode("ascii")
        req = urllib.request.Request(
            url,
            data=json.dumps(patch).encode("utf-8"),
            method="PATCH",
            headers={
                "Content-Type": "application/json-patch+json",
                "Authorization": f"Basic {token}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT):
                return
        except (urllib.error.URLError, TimeoutError) as e:
            raise FactoryError(f"Azure DevOps work item patch failed for {wi_id}: {e}") from e
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fp:
        json.dump(patch, fp)
    try:
        az("rest", "--method", "patch", "--resource", ADO_AAD_RESOURCE, "--url", url,
           "--headers", "Content-Type=application/json-patch+json", "--body", f"@{fp.name}")
    finally:
        os.unlink(fp.name)


def ado_set_tags(repo: dict, wi_id: int, add: set[str], remove: set[str],
                 assign: str | None = None, unassign: bool = False) -> None:
    item = az("boards", "work-item", "show", "--id", str(wi_id), *ado_args(repo))
    raw_tags = (item.get("fields") or {}).get("System.Tags", "")
    existing = {t.strip() for t in raw_tags.split(";") if t.strip()}
    tags = (existing | add) - remove
    if tags != existing:
        if not tags:
            patch = [{"op": "remove", "path": "/fields/System.Tags"}]
        elif existing:
            patch = [{"op": "replace", "path": "/fields/System.Tags", "value": "; ".join(sorted(tags))}]
        else:
            patch = [{"op": "add", "path": "/fields/System.Tags", "value": "; ".join(sorted(tags))}]
        ado_patch_work_item(repo, wi_id, patch)
    if assign or unassign:
        az("boards", "work-item", "update", "--id", str(wi_id), *ado_args(repo),
           "--assigned-to", assign if assign else "")


def read_ticket(ctx: Context, ref: str) -> dict:
    ticket = parse_ticket(ref)
    if ticket["kind"] == "github":
        raw = json.loads(gh(ctx.main, "issue", "view", str(ticket["id"]), "--repo", ctx.slug,
                            "--json", "number,title,body,state,labels,assignees,url"))
        comments = classify(gh_comments(ctx.main, ctx.slug, ticket["id"]))
        return {
            "ticket": ticket["ref"],
            "kind": "github",
            "id": ticket["id"],
            "title": raw["title"],
            "body": raw.get("body", ""),
            "state": raw["state"].lower(),
            "closed": raw["state"] != "OPEN",
            "labels": sorted(l["name"] for l in raw.get("labels", [])),
            "assignees": [a["login"] for a in raw.get("assignees", [])],
            "url": raw["url"],
            "comments": comments,
        }
    repo = ado_repo_for_ticket(ctx.repos)
    item = az("boards", "work-item", "show", "--id", str(ticket["id"]), *ado_args(repo))
    fields = item.get("fields") or {}
    tags = sorted(t.strip() for t in fields.get("System.Tags", "").split(";") if t.strip())
    assignee = (fields.get("System.AssignedTo") or {}).get("uniqueName")
    comments = classify(ado_work_item_comments(repo, ticket["id"]))
    state = fields.get("System.State", "")
    return {
        "ticket": ticket["ref"],
        "kind": "ado",
        "id": ticket["id"],
        "title": fields.get("System.Title", ""),
        "body": fields.get("System.Description", ""),
        "state": state,
        "closed": state in ADO_CLOSED_STATES,
        "labels": tags,
        "assignees": [assignee] if assignee else [],
        "url": item.get("_links", {}).get("html", {}).get("href", ""),
        "comments": comments,
    }


def remote_branches(repo_path: str, prefix: str) -> list[str]:
    out = git(repo_path, "ls-remote", "--heads", "origin", f"refs/heads/{prefix}*", check=False)
    branches = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].startswith("refs/heads/"):
            branches.append(parts[1].removeprefix("refs/heads/"))
    return sorted(branches)


def pr_progress(comments: list[dict], head: str) -> dict:
    reviews = [c for c in comments if c["role"] == "factory" and c["kind"] == "review"]
    rebases = [c for c in comments if c["role"] == "factory" and c["kind"] == "rebase"]
    stops = [c for c in comments if c["role"] == "factory" and c["kind"] == "stop"]
    last_stop_at = stops[-1]["at"] if stops else ""
    last_ship_at = max(
        [r["at"] for r in reviews if (r.get("data") or {}).get("verdict") == "ship"],
        default="",
    )
    round_reset_at = max(last_stop_at, last_ship_at)
    recent_reviews = [r for r in reviews if r["at"] > round_reset_at]
    recent_rebases = [r for r in rebases if r["at"] > last_stop_at]
    last_review = reviews[-1]["data"] if reviews else None
    last_reply_at = max([c["at"] for c in comments if c["role"] == "factory" and c["kind"] in ("reply", "review")], default="")
    human_comments = [{"author": c["author"], "at": c["at"], "url": c["url"], "body": c["body"]}
                      for c in comments if c["role"] == "human" and c["at"] > last_reply_at]
    return {
        "rounds_since_stop": len(recent_reviews),
        "rebases_since_stop": len(recent_rebases),
        "last_review": last_review,
        "reviewed_head": last_review.get("head") if last_review else None,
        "head_reviewed": bool(last_review and last_review.get("head") == head),
        "human_comments": human_comments,
    }


def list_ticket_prs(ctx: Context, ticket: dict) -> list[dict]:
    prs = []
    # GitHub PRs in ace-rs
    gh_prs = json.loads(gh(ctx.main, "pr", "list", "--repo", ctx.slug, "--state", "all",
                           "--search", f"head:{ticket['prefix']}",
                           "--json", "number,title,state,isDraft,headRefName,headRefOid,url,labels", "--limit", "50"))
    for p in gh_prs:
        if not p["headRefName"].startswith(ticket["prefix"]):
            continue
        state = p["state"].lower()
        comments = classify(gh_comments(ctx.main, ctx.slug, p["number"], include_pr=True)) if state == "open" else []
        prs.append({
            "repo": CORE,
            "id": p["number"],
            "title": p["title"],
            "state": state,
            "draft": bool(p["isDraft"]),
            "branch": p["headRefName"],
            "head": p["headRefOid"],
            "url": p["url"],
            "labels": sorted(l["name"] for l in p.get("labels", [])),
            "progress": pr_progress(comments, p["headRefOid"]) if state == "open" else {},
        })
    # Azure DevOps PRs in configured site workspaces
    for name, repo in ctx.repos.items():
        if repo["host"] != "azure-devops":
            continue
        ado = repo["config"]["azure_devops"]
        found = az("repos", "pr", "list", *ado_args(repo), "--project", ado["project"],
                   "--repository", ado["repository"], "--status", "all") or []
        for p in found:
            branch = (p.get("sourceRefName") or "").removeprefix("refs/heads/")
            if not branch.startswith(ticket["prefix"]):
                continue
            status = (p.get("status") or "").lower()
            state = "open" if status == "active" else "merged" if status == "completed" else "closed"
            head = (p.get("lastMergeSourceCommit") or {}).get("commitId", "")
            comments = classify(ado_pr_comments(repo, p["pullRequestId"])) if state == "open" else []
            prs.append({
                "repo": name,
                "id": p["pullRequestId"],
                "title": p.get("title", ""),
                "state": state,
                "draft": bool(p.get("isDraft")),
                "branch": branch,
                "head": head,
                "url": f"{p.get('repository', {}).get('webUrl', '')}/pullrequest/{p['pullRequestId']}",
                "labels": sorted(ado_pr_labels(repo, p["pullRequestId"])) if state == "open" else [],
                "progress": pr_progress(comments, head) if state == "open" else {},
            })
    return prs


def ticket_state(ctx: Context, ref: str) -> dict:
    ticket = parse_ticket(ref)
    info = read_ticket(ctx, ref)
    me = gh_me(ctx.main) if ticket["kind"] == "github" else ado_me(ado_repo_for_ticket(ctx.repos))
    branches = {name: b for name, repo in ctx.repos.items() if (b := remote_branches(repo["path"], ticket["prefix"]))}
    prs = list_ticket_prs(ctx, ticket)
    open_prs = [p for p in prs if p["state"] == "open"]
    labels = set(info["labels"])

    def result(nxt: str, why: str, repo: str | None = None) -> dict:
        return {
            "ticket": info["ticket"],
            "title": info["title"],
            "me": me,
            "labels": info["labels"],
            "branches": branches,
            "prs": prs,
            "site_workspaces": sorted(name for name in ctx.repos if name != CORE),
            "next": nxt,
            "repo": repo,
            "why": why,
        }

    if info["closed"]:
        return result("done", f"ticket is {info['state']}")
    if NEEDS_HUMAN in labels:
        return result("needs-human", f"labeled {NEEDS_HUMAN}")
    if NEEDS_INFO in labels:
        questions = [c for c in info["comments"] if c["role"] == "factory" and c["kind"] == "question"]
        last_q = questions[-1]["at"] if questions else ""
        answers = [c for c in info["comments"] if c["role"] == "human" and c["at"] > last_q]
        if not answers:
            return result("needs-info", f"labeled {NEEDS_INFO} with no human answer since the last question")
    if not open_prs:
        if prs and all(p["state"] == "merged" for p in prs):
            return result("done", "all factory PRs are merged")
        if READY not in labels and IN_PROGRESS not in labels and NEEDS_INFO not in labels:
            return result("not-ready", f"ticket is not labeled {READY}")
        return result("implement", "no open draft PR yet")

    # Inspect open PRs in deterministic order (ace-rs first, then site workspaces)
    ordered = sorted(open_prs, key=lambda p: (p["repo"] != CORE, p["repo"]))
    for pr in ordered:
        pr["base"] = pr_base_check(ctx.repos[pr["repo"]], pr)

    def rebase_or_stop(pr: dict, why: str) -> dict:
        if pr["progress"]["rebases_since_stop"] >= MAX_REBASES:
            return result("needs-human", f"{pr['repo']} PR reached {MAX_REBASES} rebases without settling", pr["repo"])
        return result("rebase", why, pr["repo"])

    for pr in ordered:
        prog = pr["progress"]
        base = pr["base"]
        hard_conflicts = base["conflicts"] or base["migration_conflicts"]
        if prog["human_comments"]:
            return result("rework", f"{pr['repo']} PR has {len(prog['human_comments'])} unanswered human comment(s)", pr["repo"])
        if not pr["draft"]:
            if hard_conflicts:
                return rebase_or_stop(
                    pr,
                    f"{pr['repo']} promoted PR conflicts with origin/{base['base']} ({', '.join(hard_conflicts)})",
                )
            if not prog["head_reviewed"]:
                return result("review", f"{pr['repo']} PR head {pr['head'][:12]} has not been reviewed yet", pr["repo"])
            lr = prog["last_review"] or {}
            if lr.get("held") == "rules":
                return result("needs-human", f"{pr['repo']} PR is held on pending rule changes", pr["repo"])
            if lr.get("verdict") != "ship":
                if prog["rounds_since_stop"] >= MAX_ROUNDS:
                    return result("needs-human", f"{pr['repo']} PR reached {MAX_ROUNDS} rounds without shipping", pr["repo"])
                return result("rework", f"{pr['repo']} PR review verdict is {lr.get('verdict')}", pr["repo"])
            continue
        if not prog["head_reviewed"]:
            if base["rebase"]:
                return rebase_or_stop(
                    pr,
                    f"{pr['repo']} PR needs rebase onto origin/{base['base']} ({', '.join(hard_conflicts or base['overlap'])})",
                )
            return result("review", f"{pr['repo']} PR head {pr['head'][:12]} has not been reviewed yet", pr["repo"])
        lr = prog["last_review"] or {}
        if lr.get("held") == "rules":
            return result("needs-human", f"{pr['repo']} PR is held on pending rule changes", pr["repo"])
        if lr.get("verdict") != "ship":
            if prog["rounds_since_stop"] >= MAX_ROUNDS:
                return result("needs-human", f"{pr['repo']} PR reached {MAX_ROUNDS} rounds without shipping", pr["repo"])
            return result("rework", f"{pr['repo']} PR review verdict is {lr.get('verdict')}", pr["repo"])
        if base["rebase"]:
            return rebase_or_stop(
                pr,
                f"{pr['repo']} PR drifted from origin/{base['base']} before promote ({', '.join(hard_conflicts or base['overlap'])})",
            )

    if any(p["draft"] for p in open_prs):
        return result("promote", "every open draft PR shipped with no unanswered comments")
    return result("done", "every open PR is already ready for review")


def find_pr(ctx: Context, ref: str, repo_name: str) -> dict:
    state = ctx.state(ref)
    for pr in state["prs"]:
        if pr["repo"] == repo_name and pr["state"] == "open":
            return pr
    raise FactoryError(f"{ref} has no open {repo_name} PR")


# ---------------------------------------------------------------- commenting

def post_comment(ctx: Context, ref: str, kind: str, body: str, repo_name: str | None) -> dict:
    ticket = parse_ticket(ref)
    if kind != "review" and not MARKER_RE.search(body):
        body = f"{body}\n\n{marker(kind, {'ticket': ticket['ref']})}"
    if repo_name is None:
        if ticket["kind"] == "github":
            publish_text(ctx, ctx.repos[CORE], body)
            url = gh(ctx.main, "issue", "comment", str(ticket["id"]), "--repo", ctx.slug, "--body-file", "-", stdin=body).strip()
            return {"posted": url}
        repo = ado_repo_for_ticket(ctx.repos)
        ado = repo["config"]["azure_devops"]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fp:
            json.dump({"text": ado_html(body)}, fp)
        try:
            az("devops", "invoke", *ado_args(repo), "--area", "wit", "--resource", "comments",
               "--route-parameters", f"project={ado['project']}", f"workItemId={ticket['id']}",
               "--http-method", "POST", "--in-file", fp.name, "--api-version", ADO_COMMENTS_API)
        finally:
            os.unlink(fp.name)
        return {"posted": ticket["ref"]}

    repo = ctx.repos[repo_name]
    pr = find_pr(ctx, ref, repo_name)
    if repo["public"]:
        publish_text(ctx, repo, body)
        url = gh(ctx.main, "pr", "comment", str(pr["id"]), "--repo", ctx.slug, "--body-file", "-", stdin=body).strip()
        return {"posted": url}
    ado = repo["config"]["azure_devops"]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fp:
        json.dump({"comments": [{"parentCommentId": 0, "content": body, "commentType": 1}], "status": 1}, fp)
    try:
        az("devops", "invoke", *ado_args(repo), "--area", "git", "--resource", "pullRequestThreads",
           "--route-parameters", f"project={ado['project']}", f"repositoryId={ado['repository']}",
           f"pullRequestId={pr['id']}", "--http-method", "POST", "--in-file", fp.name, "--api-version", ADO_API)
    finally:
        os.unlink(fp.name)
    return {"posted": pr["url"]}


# ---------------------------------------------------------------- worktrees

def parse_git_version(out: str) -> tuple[int, int] | None:
    match = re.search(r"(\d+)\.(\d+)", out)
    return (int(match.group(1)), int(match.group(2))) if match else None


def git_version_str(out: str) -> str:
    match = re.search(r"\d+\.\d+(?:\.\d+)?", out)
    return match.group(0) if match else (out.strip() or "unknown")


def supports_relative_worktrees(repo_path: str) -> bool:
    host_ver = parse_git_version(run(["git", "--version"], cwd=repo_path, check=False))
    if not (host_ver and host_ver >= (2, 48)):
        return False
    if dev_running(repo_path):
        dev_ver = parse_git_version(dev_git_version(repo_path))
        return bool(dev_ver and dev_ver >= (2, 48))
    return True


def find_worktree(repo_main: str, name: str) -> str | None:
    out = git(repo_main, "worktree", "list", "--porcelain", check=False)
    for line in out.splitlines():
        if line.startswith("worktree "):
            path = line.removeprefix("worktree ").strip()
            if os.path.basename(path) == name:
                return path
    return None


def ensure_one_worktree(repo: dict, ticket: dict, slug: str | None) -> dict:
    repo_main = repo["path"]
    name = worktree_name(ticket, repo["name"])
    existing = find_worktree(repo_main, name)
    if existing:
        branch = git(existing, "rev-parse", "--abbrev-ref", "HEAD").strip()
        head = git(existing, "rev-parse", "HEAD").strip()
        clean = not bool(git(existing, "status", "--porcelain").strip())
        cpath, dexec = dev_exec_for(repo_main, existing)
        return {
            "repo": repo["name"],
            "path": existing,
            "container_path": cpath,
            "branch": branch,
            "head": head,
            "clean": clean,
            "dev_exec": dexec,
            "reused": True,
        }

    base = base_branch(repo_main)
    git(repo_main, "fetch", "--quiet", "origin", base)
    existing_remote = remote_branches(repo_main, ticket["prefix"])
    root, _ = worktree_root(repo_main)
    os.makedirs(root, exist_ok=True)
    target = os.path.join(root, name)
    rel_flag = ["--relative-paths"] if supports_relative_worktrees(repo_main) else []

    if existing_remote:
        branch = existing_remote[0]
        git(repo_main, "fetch", "--quiet", "origin", f"{branch}:refs/remotes/origin/{branch}")
        git(repo_main, "worktree", "add", *rel_flag, "-B", branch, target, f"origin/{branch}")
    else:
        branch = f"{ticket['prefix']}{slugify(slug or 'work')}"
        git(repo_main, "worktree", "add", *rel_flag, "-b", branch, target, f"origin/{base}")
    head = git(target, "rev-parse", "HEAD").strip()
    cpath, dexec = dev_exec_for(repo_main, target)
    return {
        "repo": repo["name"],
        "path": target,
        "container_path": cpath,
        "branch": branch,
        "head": head,
        "clean": True,
        "dev_exec": dexec,
        "reused": False,
    }


def create_worktree(ctx: Context, ref: str, slug: str | None, repo_names: list[str]) -> dict:
    ticket = parse_ticket(ref)
    if not slug:
        slug = ctx.read(ref)["title"]
    targets = list(dict.fromkeys(repo_names)) if repo_names else [CORE]
    unknown = [r for r in targets if r not in ctx.repos]
    if unknown:
        raise FactoryError(f"unknown repo(s): {', '.join(unknown)}; known: {', '.join(sorted(ctx.repos))}")
    if any(name != CORE for name in targets):
        # Site workspaces resolve ace-rs crates from the local ace-rs checkout by git tag; fetch
        # tags first so tags pushed on origin (for example by the auto-tag workflow) are visible.
        git(ctx.main, "fetch", "--quiet", "--tags", "origin")
    created = {name: ensure_one_worktree(ctx.repos[name], ticket, slug) for name in targets}
    return {"ticket": ticket["ref"], "worktrees": created}


def unpushed(repo_path: str) -> list[str]:
    problems = []
    if git(repo_path, "status", "--porcelain").strip():
        problems.append(f"{repo_path} has uncommitted changes")
    branch = git(repo_path, "rev-parse", "--abbrev-ref", "HEAD").strip()
    if branch.startswith("factory/"):
        remote = git(repo_path, "rev-parse", "--verify", "--quiet", f"origin/{branch}", check=False).strip()
        head = git(repo_path, "rev-parse", "HEAD").strip()
        if remote != head:
            problems.append(f"{repo_path}: {branch} is not pushed at {head[:12]}")
    return problems


def remove_worktree(ctx: Context, ref: str, repo_name: str | None = None, discard: bool = False) -> dict:
    if discard and not repo_name:
        raise FactoryError("--discard requires --repo")
    if repo_name and repo_name not in ctx.repos:
        raise FactoryError(f"unknown repo {repo_name!r}")
    ticket = parse_ticket(ref)
    target_repos = {repo_name: ctx.repos[repo_name]} if repo_name else ctx.repos
    found: list[tuple[str, dict, str]] = []
    for name, repo in target_repos.items():
        wt = find_worktree(repo["path"], worktree_name(ticket, name))
        if wt:
            found.append((name, repo, wt))
    if not found:
        return {"removed": False, "why": "no worktree"}
    if not discard:
        problems = []
        for _, _, wt in found:
            problems += unpushed(wt)
        if problems:
            raise FactoryError("not removing worktree(s): " + "; ".join(problems))
    removed = []
    for name, repo, wt in found:
        git(repo["path"], "worktree", "remove", "--force", wt)
        removed.append({"repo": name, "path": wt})
    return {"removed": True, "worktrees": removed}


# ---------------------------------------------------------------- pushing, checks, PRs

def migration_conflicts(repo_path: str, merge_base: str, head: str, upstream: str) -> list[str]:
    """New migrations on head whose number is at or below a new migration added on upstream."""
    their_max: dict[str, int] = {}
    for path in git(repo_path, "diff", "--name-only", "--diff-filter=AR", merge_base, upstream).splitlines():
        if m := MIGRATION.search(path):
            directory, number = os.path.dirname(path), int(m.group(2))
            their_max[directory] = max(their_max.get(directory, -1), number)
    if not their_max:
        return []
    collisions = []
    for path in git(repo_path, "diff", "--name-only", "--diff-filter=AR", merge_base, head).splitlines():
        if m := MIGRATION.search(path):
            directory, number = os.path.dirname(path), int(m.group(2))
            if directory in their_max and number <= their_max[directory]:
                collisions.append(path)
    return sorted(collisions)


def base_check(repo_path: str, head: str, base: str, fetch: bool = True) -> dict:
    """Whether the base moved under the patch: overlapping files, merge conflicts, or migration collisions."""
    if fetch:
        git(repo_path, "fetch", "--quiet", "origin", base)
    upstream = f"origin/{base}"
    merge_base = git(repo_path, "merge-base", head, upstream).strip()
    ours = set(git(repo_path, "diff", "--name-only", merge_base, head).split())
    theirs = set(git(repo_path, "diff", "--name-only", merge_base, upstream).split())
    behind = int(git(repo_path, "rev-list", "--count", f"{head}..{upstream}").strip())
    merge = subprocess.run(["git", "-C", repo_path, "merge-tree", "--write-tree", "--name-only", "--no-messages", upstream, head],
                           capture_output=True, text=True, timeout=TIMEOUT)
    if merge.returncode not in (0, 1):
        raise FactoryError(f"git merge-tree failed: {merge.stderr.strip()}")
    conflicts = merge.stdout.splitlines()[1:] if merge.returncode == 1 else []
    overlap = sorted(ours & theirs)
    mconflicts = migration_conflicts(repo_path, merge_base, head, upstream)
    return {
        "base": base,
        "behind": behind,
        "overlap": overlap,
        "conflicts": conflicts,
        "migration_conflicts": mconflicts,
        "rebase": bool(overlap or conflicts or mconflicts),
    }


def pr_base_check(repo: dict, pr: dict) -> dict:
    base = base_branch(repo["path"])
    branch = pr["branch"]
    git(repo["path"], "fetch", "--quiet", "origin", base, f"refs/heads/{branch}:refs/remotes/origin/{branch}")
    head = pr.get("head") or ""
    if not (head and git(repo["path"], "rev-parse", "--verify", "--quiet", f"{head}^{{commit}}", check=False).strip()):
        head = f"origin/{branch}"
    return base_check(repo["path"], head, base, fetch=False)


def ticket_base_check(ctx: Context, ref: str, repo_name: str) -> dict:
    ticket = parse_ticket(ref)
    repo = ctx.repos[repo_name]
    wt = find_worktree(repo["path"], worktree_name(ticket, repo_name))
    if wt:
        path, head = wt, "HEAD"
    else:
        branch = (remote_branches(repo["path"], ticket["prefix"]) or [None])[0]
        if not branch:
            raise FactoryError(f"{ref} has no {repo_name} branch")
        git(repo["path"], "fetch", "--quiet", "origin", f"{branch}:refs/remotes/origin/{branch}")
        path, head = repo["path"], f"origin/{branch}"
    return {"repo": repo_name, **base_check(path, head, base_branch(repo["path"]))}


def changed_files(repo_path: str, base: str) -> list[str]:
    merge_base = git(repo_path, "merge-base", "HEAD", f"origin/{base}").strip()
    changed = set(git(repo_path, "diff", "--name-only", "--diff-filter=d", merge_base).split())
    changed |= set(git(repo_path, "ls-files", "--others", "--exclude-standard").split())
    return sorted(changed)


def check_commands(checks: list[dict], changed: list[str]) -> list[dict]:
    planned = []
    for check in checks:
        files = [f for f in changed if any(fnmatch.fnmatch(f, p) for p in check["paths"])] if check.get("paths") else changed
        if check.get("paths") and not files:
            planned.append({"name": check["name"], "skipped": "it changes none of " + ", ".join(check["paths"])})
            continue
        planned.append({"name": check["name"], "command": check["command"].replace("{changed}", " ".join(shlex.quote(f) for f in files))})
    return planned


def run_checks(ctx: Context, ref: str, repo_name: str) -> dict:
    repo = ctx.repos.get(repo_name)
    if not repo or repo["public"]:
        raise FactoryError(f"{repo_name} is not a site workspace with a {CONFIG}")
    ticket = parse_ticket(ref)
    wt = find_worktree(repo["path"], worktree_name(ticket, repo_name))
    if not wt:
        raise FactoryError(f"{ref} has no {repo_name} worktree")
    _, dexec = dev_exec_for(repo["path"], wt)
    if not dexec:
        raise FactoryError(f"{repo_name} has no running dev container with {wt} mounted")
    git(wt, "fetch", "--quiet", "origin", base_branch(repo["path"]))
    results = []
    for check in check_commands(repo["config"].get("check", []), changed_files(wt, base_branch(repo["path"]))):
        if "skipped" in check:
            results.append(check)
            continue
        cmd = shlex.split(dexec) + ["sh", "-c", check["command"]]
        try:
            result = subprocess.run(cmd, cwd=repo["path"], capture_output=True, text=True, timeout=CHECK_TIMEOUT)
            results.append({**check, "exit": result.returncode, "output": (result.stdout + result.stderr)[-4000:]})
        except subprocess.TimeoutExpired:
            results.append({**check, "exit": None, "output": f"timed out after {CHECK_TIMEOUT}s"})
    return {"ok": all(r.get("exit", 0) == 0 for r in results), "checks": results}


def verify_worktree(ctx: Context, ref: str, repo_name: str = CORE, no_cache: bool = False) -> dict:
    """Run prepare.py --verify on TICKET's worktree so a clean /ace-review round can reuse the passing checks."""
    repo = ctx.repos.get(repo_name)
    if not repo:
        raise FactoryError(f"unknown repo {repo_name!r}")
    ticket = parse_ticket(ref)
    wt = find_worktree(repo["path"], worktree_name(ticket, repo_name))
    if not wt:
        raise FactoryError(f"{ref} has no {repo_name} worktree")
    _, dexec = dev_exec_for(repo["path"], wt)
    if not dexec:
        raise FactoryError(f"{repo_name} has no running dev container with {wt} mounted")
    base = base_branch(repo["path"])
    git(wt, "fetch", "--quiet", "origin", base)
    prepare_py = os.path.join(REVIEW_SCRIPTS, "prepare.py")
    cmd = [sys.executable, prepare_py, "--verify", "--repo", wt, "--base", f"origin/{base}", "--exec", dexec]
    if no_cache:
        cmd.append("--no-cache")
    try:
        proc = subprocess.run(cmd, cwd=ctx.main, capture_output=True, text=True, errors="replace", timeout=CHECK_TIMEOUT)
    except subprocess.TimeoutExpired as e:
        raise FactoryError(f"verify timed out after {CHECK_TIMEOUT}s") from e
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        raise FactoryError(f"prepare.py --verify exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[-500:]}") from e
    return {"repo": repo_name, **data}


def push(ctx: Context, ref: str, repo_name: str) -> dict:
    ticket = parse_ticket(ref)
    repo = ctx.repos[repo_name]
    wt = find_worktree(repo["path"], worktree_name(ticket, repo_name))
    if not wt:
        raise FactoryError(f"{ref} has no {repo_name} worktree")
    branch = git(wt, "rev-parse", "--abbrev-ref", "HEAD").strip()
    if not branch.startswith(ticket["prefix"]):
        raise FactoryError(f"{wt} is on {branch}, not a {ticket['prefix']}* branch")
    base = base_branch(repo["path"])
    git(wt, "fetch", "--quiet", "origin", base)
    if repo["public"]:
        try:
            check_public_range(ctx.main, wt, f"origin/{base}..HEAD", branch, required_denylists(ctx))
        except public_text.CheckError as e:
            raise FactoryError(f"refusing to push: {e}") from e
    git(wt, "push", "--quiet", "--force-with-lease", "-u", "origin", f"HEAD:refs/heads/{branch}")
    return {"pushed": branch, "repo": repo_name, "head": git(wt, "rev-parse", "HEAD").strip()}


def closing(ticket: dict, body: str) -> str:
    if ticket["kind"] != "github" or re.search(rf"\b(fix(e[sd])?|close[sd]?|resolve[sd]?) #{ticket['id']}\b", body, re.IGNORECASE):
        return body
    return f"{body}\n\nFixes #{ticket['id']}"


def check_ado_description(body: str) -> None:
    if len(body) > ADO_DESCRIPTION_LIMIT:
        raise FactoryError(f"the description is {len(body)} characters; Azure DevOps takes {ADO_DESCRIPTION_LIMIT}")


def pr_create(ctx: Context, ref: str, repo_name: str, title: str, body: str) -> dict:
    ticket = parse_ticket(ref)
    state = ctx.state(ref)
    branch = (state["branches"].get(repo_name) or [None])[0]
    if not branch:
        raise FactoryError(f"push {repo_name}'s branch before opening its PR")
    if any(pr["repo"] == repo_name and pr["state"] == "open" for pr in state["prs"]):
        raise FactoryError(f"{ref} already has an open {repo_name} PR")
    repo = ctx.repos[repo_name]
    if repo["public"]:
        body = closing(ticket, body)
        publish_text(ctx, repo, f"{title}\n{body}")
        url = gh(ctx.main, "pr", "create", "--repo", ctx.slug, "--draft", "--head", branch, "--base", base_branch(ctx.main),
                 "--title", title, "--body-file", "-", stdin=body).strip()
        return {"pr": url}
    check_ado_description(body)
    ado = repo["config"]["azure_devops"]
    pr = az("repos", "pr", "create", *ado_args(repo), "--project", ado["project"], "--repository", ado["repository"],
            "--source-branch", branch, "--target-branch", base_branch(repo["path"]), "--title", title,
            "--description", body, "--draft", "true")
    if ticket["kind"] == "ado":
        az("repos", "pr", "work-item", "add", *ado_args(repo), "--id", str(pr["pullRequestId"]), "--work-items", str(ticket["id"]))
    return {"pr": f"{pr.get('repository', {}).get('webUrl', '')}/pullrequest/{pr['pullRequestId']}"}


def pr_body(ctx: Context, ref: str, repo_name: str, body: str) -> dict:
    repo = ctx.repos[repo_name]
    pr = find_pr(ctx, ref, repo_name)
    if repo["public"]:
        body = closing(parse_ticket(ref), body)
        publish_text(ctx, repo, body)
        gh(ctx.main, "pr", "edit", str(pr["id"]), "--repo", ctx.slug, "--body-file", "-", stdin=body)
    else:
        check_ado_description(body)
        az("repos", "pr", "update", "--id", str(pr["id"]), *ado_args(repo), "--description", body)
    return {"updated": pr["url"]}


def _check_image_magic(ext: str, data: bytes) -> bool:
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext == ".gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if ext in (".jpg", ".jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


def _ensure_pr_assets_release(ctx: Context) -> None:
    try:
        gh(ctx.main, "release", "view", PR_ASSETS_TAG, "--repo", ctx.slug, "--json", "tagName")
        return
    except FactoryError as e:
        msg = str(e).lower()
        if "not found" not in msg and "404" not in msg:
            raise
    gh(
        ctx.main, "release", "create", PR_ASSETS_TAG, "--repo", ctx.slug,
        "--target", base_branch(ctx.main),
        "--title", PR_ASSETS_TITLE,
        "--notes", PR_ASSETS_NOTES,
        "--prerelease", "--latest=false",
    )


def _ado_auth_header() -> str:
    pat = os.environ.get("AZURE_DEVOPS_EXT_PAT")
    if pat:
        token = base64.b64encode(f":{pat}".encode()).decode("ascii")
        return f"Basic {token}"
    token_resp = az("account", "get-access-token", "--resource", ADO_AAD_RESOURCE)
    token = (token_resp or {}).get("accessToken")
    if not token:
        raise FactoryError("az account get-access-token returned no accessToken for Azure DevOps")
    return f"Bearer {token}"


def pr_asset(ctx: Context, ref: str, repo_name: str, file_path: str,
             name: str | None = None, alt: str | None = None) -> dict:
    if repo_name not in ctx.repos:
        raise FactoryError(f"unknown repo {repo_name}")
    repo = ctx.repos[repo_name]
    ticket = parse_ticket(ref)
    ext = os.path.splitext(file_path)[1].lower()
    if ext not in PR_ASSET_EXTENSIONS:
        allowed = ", ".join(sorted(PR_ASSET_EXTENSIONS))
        raise FactoryError(f"unsupported PR asset extension {ext or '(none)'}; allowed: {allowed}")
    try:
        with open(file_path, "rb") as fp:
            data = fp.read(PR_ASSET_MAX_BYTES + 1)
    except OSError as e:
        raise FactoryError(f"cannot read {file_path}: {e}") from e
    if not data:
        raise FactoryError(f"PR asset {file_path} is empty")
    if len(data) > PR_ASSET_MAX_BYTES:
        raise FactoryError(f"PR asset {file_path} exceeds {PR_ASSET_MAX_BYTES} bytes; compress or trim it first")
    if not _check_image_magic(ext, data):
        raise FactoryError(f"PR asset {file_path} does not match {ext} file header")

    if name:
        base = os.path.basename(name)
        raw_stem, name_ext = os.path.splitext(base)
        if name_ext and name_ext.lower() != ext:
            raise FactoryError(f"--name extension {name_ext} does not match source file extension {ext}")
    else:
        raw_stem = os.path.splitext(os.path.basename(file_path))[0]
    stem = re.sub(r"[^a-z0-9]+", "-", raw_stem.lower()).strip("-")
    if not stem:
        raise FactoryError("PR asset name has no alphanumeric characters")

    prefix = f"ticket-{ticket['id']}-" if ticket["kind"] == "github" else f"ticket-ado-{ticket['id']}-"
    asset_name = f"{stem if stem.startswith(prefix) else prefix + stem}{ext}"
    alt_text = (alt.strip() if alt else stem.removeprefix(prefix).replace("-", " "))
    alt_md = alt_text.replace("[", r"\[").replace("]", r"\]")

    if repo["public"]:
        publish_text(ctx, repo, f"{asset_name}\n{alt_text}")

    if repo["host"] == "github":
        _ensure_pr_assets_release(ctx)
        with tempfile.TemporaryDirectory() as tmpdir:
            staged = os.path.join(tmpdir, asset_name)
            with open(staged, "wb") as fp:
                fp.write(data)
            gh(ctx.main, "release", "upload", PR_ASSETS_TAG, staged, "--repo", ctx.slug, "--clobber")
        url = f"https://github.com/{ctx.slug}/releases/download/{PR_ASSETS_TAG}/{asset_name}"
        return {
            "repo": repo_name,
            "tag": PR_ASSETS_TAG,
            "name": asset_name,
            "bytes": len(data),
            "url": url,
            "markdown": f"![{alt_md}]({url})",
        }

    pr = find_pr(ctx, ref, repo_name)
    ado = repo["config"]["azure_devops"]
    org = ado["organization"].rstrip("/")
    proj = urllib.parse.quote(ado["project"], safe="")
    ado_repo = urllib.parse.quote(ado["repository"], safe="")
    quoted_name = urllib.parse.quote(asset_name, safe="")
    upload_url = f"{org}/{proj}/_apis/git/repositories/{ado_repo}/pullRequests/{pr['id']}/attachments/{quoted_name}?api-version={ADO_API}"
    req = urllib.request.Request(
        upload_url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/octet-stream",
            "Authorization": _ado_auth_header(),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        raise FactoryError(f"Azure DevOps PR attachment upload failed for {asset_name}: {e}") from e
    url = payload.get("url")
    if not url:
        raise FactoryError(f"Azure DevOps PR attachment response omitted url for {asset_name}")
    return {
        "repo": repo_name,
        "pr": pr["url"],
        "name": asset_name,
        "bytes": len(data),
        "url": url,
        "markdown": f"![{alt_md}]({url})",
    }


def pr_draft(ctx: Context, ref: str, repo_name: str) -> dict:
    repo = ctx.repos[repo_name]
    pr = find_pr(ctx, ref, repo_name)
    if pr["draft"]:
        return {"draft": pr["url"], "already_draft": True}
    if repo["host"] == "github":
        gh(ctx.main, "pr", "ready", "--undo", str(pr["id"]), "--repo", ctx.slug)
    else:
        az("repos", "pr", "update", "--id", str(pr["id"]), *ado_args(repo), "--draft", "true")
    return {"draft": pr["url"], "already_draft": False}


def ado_pr_labels(repo: dict, pr_id: int, method: str = "GET", name: str | None = None) -> list[str]:
    ado = repo["config"]["azure_devops"]
    route = ["--route-parameters", f"project={ado['project']}", f"repositoryId={ado['repository']}", f"pullRequestId={pr_id}"]
    if method == "DELETE":
        route.append(f"labelIdOrName={name}")
    args = ["devops", "invoke", *ado_args(repo), "--area", "git", "--resource", "pullRequestLabels", *route,
            "--http-method", method, "--api-version", ADO_API]
    if method != "POST":
        result = az(*args)
        return [l["name"] for l in (result or {}).get("value", [])]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fp:
        json.dump({"name": name}, fp)
    try:
        az(*args, "--in-file", fp.name)
    finally:
        os.unlink(fp.name)
    return []


def pr_labels(ctx: Context, ref: str, repo_name: str, add: list[str], remove: list[str]) -> dict:
    repo = ctx.repos[repo_name]
    pr = find_pr(ctx, ref, repo_name)
    if bad := sorted(l for l in add + remove if l in LABELS):
        raise FactoryError(f"{', '.join(bad)} label the ticket's state, not a PR")
    if repo["host"] == "github":
        existing = label_names(ctx)
        if unknown := sorted(set(add) - existing):
            raise FactoryError(f"the repo has no label {', '.join(unknown)}; pick from: {', '.join(sorted(existing - set(LABELS)))}")
        if add or remove:
            args = ["pr", "edit", str(pr["id"]), "--repo", ctx.slug]
            for label in add:
                args += ["--add-label", label]
            for label in remove:
                args += ["--remove-label", label]
            gh(ctx.main, *args)
        labels = json.loads(gh(ctx.main, "pr", "view", str(pr["id"]), "--repo", ctx.slug, "--json", "labels"))["labels"]
        return {"pr": pr["url"], "labels": sorted(l["name"] for l in labels), "available": sorted(existing - set(LABELS))}
    for label in add:
        ado_pr_labels(repo, pr["id"], "POST", label)
    for label in remove:
        ado_pr_labels(repo, pr["id"], "DELETE", label)
    return {"pr": pr["url"], "labels": sorted(ado_pr_labels(repo, pr["id"]))}


def post_review(ctx: Context, ref: str, repo_name: str, bundle: str) -> dict:
    with open(os.path.join(bundle, "factory.json")) as fp:
        result = json.load(fp)
    report = read_body(os.path.join(bundle, "report.md"))
    report = re.sub(r"\s*Bundle: [^<\n]*", "", report)
    pr = find_pr(ctx, ref, repo_name)
    if result.get("head") != pr["head"]:
        raise FactoryError(f"the review is of {str(result.get('head'))[:12]}, but the PR's head is {str(pr['head'])[:12]}; push, then review again")
    data = {key: result[key] for key in ("round", "head", "verdict", "open", "bundle")}
    if result.get("held"):
        data["held"] = result["held"]
    body = f"{report}\n\n{marker('review', {**data, 'ticket': parse_ticket(ref)['ref']})}"
    posted = post_comment(ctx, ref, "review", body, repo_name)
    return {**posted, "verdict": result["verdict"], "round": result["round"]}


def promote(ctx: Context, ref: str) -> dict:
    state = ctx.state(ref)
    if state["next"] != "promote":
        raise FactoryError(f"{ref} is not ready to promote: {state['why']}")
    done = []
    for pr in state["prs"]:
        if pr["state"] != "open" or not pr["draft"]:
            continue
        repo = ctx.repos[pr["repo"]]
        if repo["host"] == "github":
            gh(ctx.main, "pr", "ready", str(pr["id"]), "--repo", ctx.slug)
        else:
            az("repos", "pr", "update", "--id", str(pr["id"]), *ado_args(repo), "--draft", "false")
        done.append(pr["url"])
    set_labels(ctx, ref, add=set(), remove={IN_PROGRESS, READY})
    return {"ready": done}


# ---------------------------------------------------------------- labels and claiming

def set_labels(ctx: Context, ref: str, add: set[str], remove: set[str], assign: bool = False, unassign: bool = False) -> None:
    ticket = parse_ticket(ref)
    if ticket["kind"] == "github":
        args = ["issue", "edit", str(ticket["id"]), "--repo", ctx.slug]
        for label in sorted(add):
            args += ["--add-label", label]
        for label in sorted(remove):
            args += ["--remove-label", label]
        if assign:
            args += ["--add-assignee", "@me"]
        if unassign:
            args += ["--remove-assignee", "@me"]
        gh(ctx.main, *args)
    else:
        repo = ado_repo_for_ticket(ctx.repos)
        ado_set_tags(repo, ticket["id"], add, remove, assign=ado_me(repo) if assign else None, unassign=unassign)


def extract_crates(text: str | None) -> set[str]:
    """Extract ace-* crate names mentioned in a ticket title/body or changed file path."""
    if not text:
        return set()
    found = {m.group(1) for m in CRATE_RE.finditer(text.lower()) if m.group(1) not in NON_CRATE_NAMES}
    for m in re.finditer(r"\bcrates/([a-z0-9][a-z0-9_-]*)/", text.lower()):
        found.add(m.group(1))
    return found


def extract_files(text: str | None) -> set[str]:
    """Extract explicit file paths or specific source filenames mentioned in ticket text."""
    if not text:
        return set()
    paths = {m.group(1).lower() for m in FILE_PATH_RE.finditer(text)}
    covered_basenames = {os.path.basename(p) for p in paths}
    found = set(paths)
    for m in FILE_NAME_RE.finditer(text):
        name = m.group(1).lower()
        if name in GENERIC_FILE_NAMES or name in covered_basenames:
            continue
        found.add(name)
    return found


def likely_migration(text: str | None, files: set[str] | None = None) -> bool:
    """Whether a ticket or PR touches or is likely to add a database migration."""
    if files and any(MIGRATION.search(p) for p in files):
        return True
    return bool(text and MIGRATION_HINT_RE.search(text))


def file_overlap_matches(ours: set[str], theirs: set[str]) -> list[str]:
    """Match specific files between two tickets/PRs by exact path or non-generic basename."""
    if not ours or not theirs:
        return []
    matched: set[str] = set()
    for a in ours:
        a_norm = a.lower()
        a_base = os.path.basename(a_norm)
        for b in theirs:
            b_norm = b.lower()
            b_base = os.path.basename(b_norm)
            if a_norm == b_norm:
                matched.add(a_norm)
            elif "/" not in a_norm and a_norm not in GENERIC_FILE_NAMES and b_base == a_norm:
                matched.add(a_norm)
            elif "/" not in b_norm and b_norm not in GENERIC_FILE_NAMES and a_base == b_norm:
                matched.add(b_norm)
    return sorted(matched)


def crate_overlaps(crates: set[str], active: list[dict], exclude_ref: str | None = None) -> list[dict]:
    if not crates:
        return []
    overlaps = []
    for item in active:
        if exclude_ref and item.get("ticket") == exclude_ref:
            continue
        shared = sorted(crates & set(item.get("crates", [])))
        if shared:
            overlaps.append({"ticket": item["ticket"], "crates": shared})
    return overlaps


def merge_peer_targets(active: list[dict], open_prs: list[dict], exclude_ref: str | None = None) -> list[dict]:
    """Combine active in-progress tickets and open factory PRs by ticket ref for overlap checks."""
    by_ticket: dict[str, dict] = {}
    for item in [*active, *open_prs]:
        ref = item.get("ticket")
        if not ref or (exclude_ref and ref == exclude_ref):
            continue
        entry = by_ticket.setdefault(ref, {
            "ticket": ref,
            "crates": set(),
            "files": set(),
            "likely_migration": False,
        })
        entry["crates"].update(item.get("crates") or [])
        entry["files"].update(item.get("files") or [])
        entry["likely_migration"] = entry["likely_migration"] or bool(item.get("likely_migration"))
    return [
        {
            "ticket": ref,
            "crates": sorted(v["crates"]),
            "files": sorted(v["files"]),
            "likely_migration": v["likely_migration"],
        }
        for ref, v in by_ticket.items()
    ]


def conflict_details(crates: set[str], files: set[str], is_migration: bool, peers: list[dict],
                     exclude_ref: str | None = None) -> dict:
    crate_hits: list[dict] = []
    file_hits: list[dict] = []
    migration_hits: list[str] = []
    for peer in peers:
        ref = peer.get("ticket")
        if not ref or (exclude_ref and ref == exclude_ref):
            continue
        shared_crates = sorted(crates & set(peer.get("crates") or []))
        if shared_crates:
            crate_hits.append({"ticket": ref, "crates": shared_crates})
        shared_files = file_overlap_matches(files, set(peer.get("files") or []))
        if shared_files:
            file_hits.append({"ticket": ref, "files": shared_files})
        if is_migration and peer.get("likely_migration"):
            migration_hits.append(ref)
    return {
        "crate_overlaps": crate_hits,
        "file_overlaps": file_hits,
        "migration_overlaps": sorted(set(migration_hits)),
    }


def open_factory_pr_targets(ctx: Context) -> list[dict]:
    """Open factory/* PRs (draft and promoted) with their real changed crates, files, and migration flag."""
    targets: list[dict] = []
    try:
        prs = json.loads(gh(
            ctx.main, "pr", "list", "--repo", ctx.slug, "--state", "open",
            "--search", "head:factory/",
            "--json", "number,title,isDraft,headRefName,url,files",
            "--limit", "50",
        ) or "[]")
    except FactoryError:
        return targets
    for pr in prs:
        branch = pr.get("headRefName", "")
        ref = parse_factory_branch(branch)
        if not ref:
            continue
        paths = [
            f.get("path", "") if isinstance(f, dict) else str(f)
            for f in (pr.get("files") or [])
        ]
        paths = [p for p in paths if p]
        crates: set[str] = set()
        for p in paths:
            crates.update(extract_crates(p))
        targets.append({
            "ticket": ref,
            "pr_id": pr.get("number"),
            "draft": bool(pr.get("isDraft")),
            "url": pr.get("url", ""),
            "crates": sorted(crates),
            "files": sorted(p.lower() for p in paths),
            "likely_migration": likely_migration(None, set(paths)),
        })
    return targets


def in_progress_tickets(ctx: Context) -> list[dict]:
    """Open tickets labeled factory:in-progress across GitHub and configured ADO projects, with touched crates."""
    issues = json.loads(gh(ctx.main, "issue", "list", "--repo", ctx.slug, "--label", IN_PROGRESS, "--state", "open",
                           "--json", "number,title,body,assignees,url", "--limit", "100") or "[]")
    pr_by_ticket: dict[str, dict] = {}
    for pr in open_factory_pr_targets(ctx):
        ref = pr["ticket"]
        entry = pr_by_ticket.setdefault(ref, {"crates": set(), "files": set(), "likely_migration": False})
        entry["crates"].update(pr["crates"])
        entry["files"].update(pr["files"])
        entry["likely_migration"] = entry["likely_migration"] or pr["likely_migration"]

    active = []
    for i in issues:
        ref = str(i["number"])
        text = f"{i.get('title', '')}\n{i.get('body', '')}"
        pr_info = pr_by_ticket.get(ref, {})
        crates = extract_crates(text) | set(pr_info.get("crates") or ())
        files = extract_files(text) | set(pr_info.get("files") or ())
        is_mig = likely_migration(text, files) or bool(pr_info.get("likely_migration"))
        active.append({
            "ticket": ref,
            "title": i["title"],
            "url": i["url"],
            "assignees": [a["login"] for a in i.get("assignees") or []],
            "crates": sorted(crates),
            "files": sorted(files),
            "likely_migration": is_mig,
        })

    seen_projects: set[tuple[str, str]] = set()
    for repo in ctx.repos.values():
        if repo["host"] != "azure-devops":
            continue
        ado = repo["config"]["azure_devops"]
        key = (ado["organization"], ado["project"])
        if key in seen_projects:
            continue
        seen_projects.add(key)
        wiql = (f"SELECT [System.Id], [System.Title] FROM workitems WHERE [System.TeamProject] = '{ado['project']}' "
                f"AND [System.Tags] CONTAINS '{IN_PROGRESS}' AND [System.State] NOT IN ({', '.join(repr(s) for s in ADO_CLOSED_STATES)})")
        for item in az("boards", "query", *ado_args(repo), "--project", ado["project"], "--wiql", wiql) or []:
            title = item.get("fields", {}).get("System.Title", "")
            active.append({
                "ticket": f"ado:{item['id']}",
                "title": title,
                "url": "",
                "assignees": [],
                "crates": sorted(extract_crates(title)),
                "files": sorted(extract_files(title)),
                "likely_migration": likely_migration(title),
            })
    return active


def recommend_batch(tickets: list[dict], peers: list[dict], slots_available: int) -> list[str]:
    """Pick up to slots_available ready tickets with no crate, file, or migration conflicts."""
    if slots_available <= 0:
        return []
    picked: list[str] = []
    running = list(peers)
    for t in tickets:
        if len(picked) >= slots_available:
            break
        hits = conflict_details(
            set(t.get("crates") or []),
            set(t.get("files") or []),
            bool(t.get("likely_migration")),
            running,
            exclude_ref=t.get("ticket"),
        )
        if hits["crate_overlaps"] or hits["file_overlaps"] or hits["migration_overlaps"]:
            continue
        picked.append(t["ticket"])
        running.append({
            "ticket": t["ticket"],
            "crates": t.get("crates") or [],
            "files": t.get("files") or [],
            "likely_migration": bool(t.get("likely_migration")),
        })
    return picked


def claim(ctx: Context, ref: str, max_concurrent: int | None = None, force: bool = False) -> dict:
    state = ctx.state(ref)
    if state["next"] in ("blocked", "not-ready", "done", "needs-info", "needs-human"):
        raise FactoryError(f"cannot claim {ref}: {state['why']}")
    cap = max_concurrent_runs(max_concurrent, repo_main=ctx.main)
    ticket_ref = parse_ticket(ref)["ref"]
    active = in_progress_tickets(ctx)
    open_prs = open_factory_pr_targets(ctx)
    already_in_progress = IN_PROGRESS in (state.get("labels") or []) or any(a["ticket"] == ticket_ref for a in active)
    other_active = [a for a in active if a["ticket"] != ticket_ref]
    if not already_in_progress and not force and len(other_active) >= cap:
        names = ", ".join(f"#{a['ticket']}" if a["ticket"].isdigit() else a["ticket"] for a in other_active)
        raise FactoryError(
            f"cannot claim {ref}: concurrency cap reached ({len(other_active)}/{cap} in progress: {names}); "
            f"wait for an active run to finish or pass --force"
        )
    try:
        ticket_data = ctx.read(ref)
        text = f"{ticket_data.get('title', '')}\n{ticket_data.get('body', '')}"
        crates = extract_crates(text)
        files = extract_files(text)
        is_mig = likely_migration(text, files)
    except FactoryError:
        crates, files, is_mig = set(), set(), False
    peers = merge_peer_targets(other_active, open_prs, exclude_ref=ticket_ref)
    conflicts = conflict_details(crates, files, is_mig, peers, exclude_ref=ticket_ref)
    if not already_in_progress and not force:
        if conflicts["migration_overlaps"]:
            names = ", ".join(f"#{t}" if t.isdigit() else t for t in conflicts["migration_overlaps"])
            raise FactoryError(
                f"cannot claim {ref}: migration conflict risk with active/open PR(s) {names}; "
                f"finish and merge them first or pass --force"
            )
        if conflicts["file_overlaps"]:
            desc = "; ".join(
                f"#{h['ticket'] if h['ticket'].isdigit() else h['ticket']} ({', '.join(h['files'])})"
                for h in conflicts["file_overlaps"]
            )
            raise FactoryError(
                f"cannot claim {ref}: file conflict risk with active/open PR(s): {desc}; "
                f"wait for them to merge or pass --force"
            )
    overlaps = crate_overlaps(crates, other_active)
    set_labels(ctx, ref, add={IN_PROGRESS}, remove={READY, NEEDS_INFO}, assign=True)
    return {
        "claimed": ref,
        "by": state["me"],
        "next": state["next"],
        "active_count": len(other_active) + 1,
        "max_concurrent": cap,
        "overlap_warnings": overlaps,
        "open_pr_overlaps": conflicts["crate_overlaps"],
        "file_overlaps": conflicts["file_overlaps"],
        "migration_overlaps": conflicts["migration_overlaps"],
    }


def release(ctx: Context, ref: str, to: str, body: str | None, repo_name: str | None = None) -> dict:
    label = STOP_LABELS[to]
    if body:
        state = ctx.state(ref)
        open_repos = [pr["repo"] for pr in state["prs"] if pr["state"] == "open"]
        target = None
        if to == "needs-human" and open_repos:
            target = next((r for r in (repo_name, state.get("repo")) if r in open_repos), open_repos[0])
        post_comment(ctx, ref, "question" if to == "needs-info" else "stop" if to == "needs-human" else "note", body, target)
    set_labels(ctx, ref, add={label}, remove=set(STOP_LABELS.values()) - {label} | {IN_PROGRESS},
               unassign=to in ("needs-info", "ready"))
    return {"released": ref, "to": label}


def label_names(ctx: Context) -> set[str]:
    return {l["name"] for l in json.loads(gh(ctx.main, "label", "list", "--repo", ctx.slug, "--limit", "500", "--json", "name"))}


def ensure_labels(ctx: Context) -> dict:
    existing = label_names(ctx)
    made = []
    for name, (color, description) in LABELS.items():
        if name not in existing:
            gh(ctx.main, "label", "create", name, "--repo", ctx.slug, "--color", color, "--description", description)
            made.append(name)
    return {"created": made, "existing": sorted(set(LABELS) & existing)}


def parse_factory_branch(branch: str) -> str | None:
    """Return the ticket ref encoded in a factory/<ticket>-* branch name, or None."""
    if m := re.match(r"^factory/(\d+)-", branch):
        return m.group(1)
    if m := re.match(r"^factory/ado-(\d+)-", branch):
        return f"ado:{m.group(1)}"
    return None


def list_open_factory_prs(ctx: Context) -> list[dict]:
    """List open factory/* PRs across ace-rs and configured site workspaces."""
    prs: list[dict] = []
    gh_prs = json.loads(gh(
        ctx.main, "pr", "list", "--repo", ctx.slug, "--state", "open",
        "--search", "head:factory/",
        "--json", "number,title,isDraft,headRefName,headRefOid,url",
        "--limit", "50",
    ) or "[]")
    for p in gh_prs:
        branch = p.get("headRefName", "")
        ticket_ref = parse_factory_branch(branch)
        if not ticket_ref:
            continue
        prs.append({
            "ticket": ticket_ref,
            "repo": CORE,
            "id": p["number"],
            "title": p["title"],
            "draft": bool(p["isDraft"]),
            "branch": branch,
            "head": p["headRefOid"],
            "url": p["url"],
        })
    for name, repo in ctx.repos.items():
        if repo["host"] != "azure-devops":
            continue
        ado = repo["config"]["azure_devops"]
        found = az("repos", "pr", "list", *ado_args(repo), "--project", ado["project"],
                   "--repository", ado["repository"], "--status", "active") or []
        for p in found:
            branch = (p.get("sourceRefName") or "").removeprefix("refs/heads/")
            ticket_ref = parse_factory_branch(branch)
            if not ticket_ref:
                continue
            prs.append({
                "ticket": ticket_ref,
                "repo": name,
                "id": p["pullRequestId"],
                "title": p.get("title", ""),
                "draft": bool(p.get("isDraft")),
                "branch": branch,
                "head": (p.get("lastMergeSourceCommit") or {}).get("commitId", ""),
                "url": f"{p.get('repository', {}).get('webUrl', '')}/pullrequest/{p['pullRequestId']}",
            })
    return prs


def stale_prs(ctx: Context, requeue: bool = False) -> dict:
    """Open promoted factory/* PRs with git conflicts or migration collisions against their base."""
    skip_labels = {IN_PROGRESS, NEEDS_HUMAN, NEEDS_INFO}
    ticket_cache: dict[str, dict] = {}
    needs_rebase: list[dict] = []
    requeued: list[str] = []

    for pr in list_open_factory_prs(ctx):
        if pr["draft"]:
            continue
        base = pr_base_check(ctx.repos[pr["repo"]], pr)
        hard_conflicts = base["conflicts"] or base["migration_conflicts"]
        if not hard_conflicts:
            continue
        ticket_ref = pr["ticket"]
        if ticket_ref not in ticket_cache:
            ticket_cache[ticket_ref] = ctx.read(ticket_ref)
        ticket = ticket_cache[ticket_ref]
        labels = set(ticket.get("labels") or [])
        if ticket.get("closed") or (labels & skip_labels):
            continue
        labeled_ready = READY in labels
        if requeue and not labeled_ready:
            set_labels(ctx, ticket_ref, add={READY}, remove=set())
            labeled_ready = True
            ticket["labels"] = sorted(labels | {READY})
            requeued.append(ticket_ref)
        needs_rebase.append({
            "ticket": ticket_ref,
            "repo": pr["repo"],
            "pr_id": pr["id"],
            "url": pr["url"],
            "title": pr["title"],
            "branch": pr["branch"],
            "conflicts": base["conflicts"],
            "migration_conflicts": base["migration_conflicts"],
            "overlap": base["overlap"],
            "labeled_ready": labeled_ready,
            "why": f"{pr['repo']} promoted PR conflicts with origin/{base['base']} ({', '.join(hard_conflicts)})",
        })
    return {"needs_rebase": needs_rebase, "requeued": requeued}


def ready(ctx: Context, max_concurrent: int | None = None) -> dict:
    cap = max_concurrent_runs(max_concurrent, repo_main=ctx.main)
    active = in_progress_tickets(ctx)
    open_prs = open_factory_pr_targets(ctx)
    peers = merge_peer_targets(active, open_prs)
    issues = json.loads(gh(ctx.main, "issue", "list", "--repo", ctx.slug, "--label", READY, "--state", "open",
                           "--json", "number,title,body,labels,assignees,url", "--limit", "100"))
    tickets = []
    for i in issues:
        ref = str(i["number"])
        text = f"{i.get('title', '')}\n{i.get('body', '')}"
        crates = extract_crates(text)
        files = extract_files(text)
        is_mig = likely_migration(text, files)
        conflicts = conflict_details(crates, files, is_mig, peers, exclude_ref=ref)
        tickets.append({
            "ticket": ref,
            "title": i["title"],
            "url": i["url"],
            "assignees": [a["login"] for a in i["assignees"]],
            "crates": sorted(crates),
            "files": sorted(files),
            "likely_migration": is_mig,
            "overlaps_in_progress": crate_overlaps(crates, active, exclude_ref=ref),
            "overlaps_open_prs": conflicts["crate_overlaps"],
            "file_overlaps": conflicts["file_overlaps"],
            "migration_overlaps": conflicts["migration_overlaps"],
        })
    seen_projects: set[tuple[str, str]] = set()
    for repo in ctx.repos.values():
        if repo["host"] != "azure-devops":
            continue
        ado = repo["config"]["azure_devops"]
        key = (ado["organization"], ado["project"])
        if key in seen_projects:
            continue
        seen_projects.add(key)
        wiql = (f"SELECT [System.Id], [System.Title] FROM workitems WHERE [System.TeamProject] = '{ado['project']}' "
                f"AND [System.Tags] CONTAINS '{READY}' AND [System.State] NOT IN ({', '.join(repr(s) for s in ADO_CLOSED_STATES)})")
        for item in az("boards", "query", *ado_args(repo), "--project", ado["project"], "--wiql", wiql) or []:
            ref = f"ado:{item['id']}"
            title = item.get("fields", {}).get("System.Title", "")
            crates = extract_crates(title)
            files = extract_files(title)
            is_mig = likely_migration(title, files)
            conflicts = conflict_details(crates, files, is_mig, peers, exclude_ref=ref)
            tickets.append({
                "ticket": ref,
                "title": title,
                "url": "",
                "assignees": [],
                "crates": sorted(crates),
                "files": sorted(files),
                "likely_migration": is_mig,
                "overlaps_in_progress": crate_overlaps(crates, active, exclude_ref=ref),
                "overlaps_open_prs": conflicts["crate_overlaps"],
                "file_overlaps": conflicts["file_overlaps"],
                "migration_overlaps": conflicts["migration_overlaps"],
            })
    slots_available = max(0, cap - len(active))
    return {
        "needs_rebase": stale_prs(ctx, requeue=False)["needs_rebase"],
        "ready": tickets,
        "recommended_batch": recommend_batch(tickets, peers, slots_available),
        "in_progress": active,
        "open_prs": open_prs,
        "active_count": len(active),
        "max_concurrent": cap,
        "slots_available": slots_available,
    }


# ---------------------------------------------------------------- retro and issues

def retro_state_path(main: str) -> str:
    return os.path.join(main, "local", "factory", "retro.json")


def ado_work_item_url(ado: dict, item: dict) -> str:
    href = (item.get("_links") or {}).get("html", {}).get("href")
    if href:
        return href
    if item.get("id") is not None:
        org = ado["organization"].rstrip("/")
        project = urllib.parse.quote(ado["project"], safe="")
        return f"{org}/{project}/_workitems/edit/{item['id']}"
    return ""


def ado_find_existing(repo: dict, dedupe: str) -> dict | None:
    ado = repo["config"]["azure_devops"]
    term = dedupe.replace("'", "''")
    closed = ", ".join(repr(s) for s in ADO_CLOSED_STATES)
    wiql = (
        f"SELECT [System.Id], [System.Title], [System.State] FROM workitems "
        f"WHERE [System.TeamProject] = '{ado['project']}' "
        f"AND [System.State] NOT IN ({closed}) "
        f"AND ([System.Title] CONTAINS '{term}' OR [System.Description] CONTAINS '{term}')"
    )
    items = az("boards", "query", *ado_args(repo), "--project", ado["project"], "--wiql", wiql) or []
    if not items:
        return None
    first = items[0]
    return {
        "ref": f"ado:{first['id']}",
        "title": (first.get("fields") or {}).get("System.Title", ""),
        "url": ado_work_item_url(ado, first),
    }


def gh_find_existing(cwd: str, slug: str, dedupe: str) -> dict | None:
    rows = json.loads(gh(
        cwd, "issue", "list", "--repo", slug, "--state", "open",
        "--search", f'"{dedupe}"', "--json", "number,title,url", "--limit", "5",
    ) or "[]")
    if not rows:
        return None
    first = rows[0]
    return {"ref": f"#{first['number']}", "title": first.get("title", ""), "url": first["url"]}


def issue_create(
    ctx: Context,
    title: str,
    body: str,
    labels: list[str],
    repo_name: str = CORE,
    work_item_type: str | None = None,
    dedupe: str | None = None,
) -> dict:
    repo = ctx.repos.get(repo_name)
    if not repo:
        raise FactoryError(f"unknown repo {repo_name!r}")
    if repo["host"] == "github":
        if work_item_type is not None:
            raise FactoryError("--type applies only to trackers with work-item types (such as Azure DevOps)")
        slug = repo.get("slug") or ctx.slug
        if repo["public"]:
            publish_text(ctx, repo, f"{title}\n{body}")
        elif bad := sorted(l for l in labels if l in LABELS):
            raise FactoryError(f"refusing to add factory state label(s) {', '.join(bad)} when filing a follow-up issue; an owner adds {READY} once ready")
        if dedupe:
            existing = gh_find_existing(ctx.main, slug, dedupe)
            if existing:
                return {
                    "issue": existing["url"],
                    "existing": existing["ref"],
                    "created": False,
                    "repo": repo_name,
                }
        args = ["issue", "create", "--repo", slug, "--title", title, "--body-file", "-"]
        for label in labels:
            args += ["--label", label]
        url = gh(ctx.main, *args, stdin=body).strip()
        if repo["public"] and not dedupe:
            return {"issue": url}
        return {"issue": url, "created": True, "repo": repo_name}
    if repo["host"] == "azure-devops":
        if bad := sorted(l for l in labels if l in LABELS):
            raise FactoryError(f"refusing to add factory state tag(s) {', '.join(bad)} when filing a work item; an owner adds {READY} once ready")
        if dedupe:
            existing = ado_find_existing(repo, dedupe)
            if existing:
                return {
                    "issue": existing["url"] or existing["ref"],
                    "existing": existing["ref"],
                    "created": False,
                    "repo": repo_name,
                }
        wi_type = work_item_type or "Task"
        url = ado_work_item(repo, title, body, [repo["name"], *labels], work_item_type=wi_type)
        return {"issue": url, "created": True, "repo": repo_name, "type": wi_type}
    raise FactoryError(f"{repo_name} has no issue tracker configured in {CONFIG} (add [github] or [azure_devops])")


# ---------------------------------------------------------------- backlog

def load_bundle_json(bundle: str, name: str, default=None):
    try:
        with open(os.path.join(bundle, name)) as fp:
            return json.load(fp)
    except FileNotFoundError:
        return default


def dump_bundle_json(bundle: str, name: str, data) -> None:
    with open(os.path.join(bundle, name), "w") as fp:
        json.dump(data, fp, indent=2)


def backlog_candidates(bundle: str) -> list[dict]:
    summary = load_bundle_json(bundle, "summary.json")
    if summary is None:
        raise FactoryError(f"{bundle} is not finished: run findings.py finish first")
    flaws = {f["fid"]: f for f in load_bundle_json(bundle, "flaws.json", [])}
    keys = ("title", "file", "line", "dimension", "severity", "evidence", "impact", "fix", "risks")
    found = [{"id": f["id"], "kind": "finding", **{k: f.get(k) for k in keys}}
             for f in load_bundle_json(bundle, "verified.json", []) if f.get("origin") == "pre-existing"]
    keys = ("title", "file", "line", "area", "flaw", "workaround", "fix_size", "fix", "risks")
    found += [{"id": s["id"], "kind": "flaw", **{k: flaws[s["id"]].get(k) for k in keys}}
              for s in summary.get("flaws", []) if s.get("new") and s["id"] in flaws]
    return found


def backlog_trackers(ctx: Context, repo_name: str, candidate: dict) -> list[str]:
    if candidate["kind"] == "finding" or ctx.repos[repo_name]["public"]:
        return [repo_name if candidate["kind"] == "finding" else CORE]
    return [CORE, repo_name]


def backlog_home(ctx: Context, repo_name: str, candidate: dict, decision: dict) -> dict:
    trackers = backlog_trackers(ctx, repo_name, candidate)
    if len(trackers) == 1:
        return ctx.repos[trackers[0]]
    if decision.get("tracker") not in trackers:
        raise FactoryError(f"{candidate['id']} is a design flaw found in {repo_name}: its decision names its tracker, "
                           f"{CORE} (a flaw in ace-rs) or {repo_name} (one in {repo_name}'s own code)")
    return ctx.repos[decision["tracker"]]


def similar_issues(ctx: Context, repo_name: str, candidate: dict, home: dict) -> list[dict]:
    named = candidate.get("file") and (ctx.repos[repo_name]["public"] or not home["public"])
    term = os.path.basename(candidate["file"]) if named else candidate.get("area") or candidate["title"]
    if home["host"] == "github":
        rows = json.loads(gh(ctx.main, "issue", "list", "--repo", ctx.slug, "--state", "all", "--search", f'"{term}"',
                             "--json", "number,title,state,url", "--limit", str(SIMILAR_LIMIT)) or "[]")
        return [{"ref": f"#{r['number']}", "title": r["title"], "state": r["state"].lower(), "url": r["url"]} for r in rows]
    ado = home["config"]["azure_devops"]
    term = term.replace("'", "''")
    wiql = (f"SELECT [System.Id], [System.Title], [System.State] FROM workitems WHERE [System.TeamProject] = '{ado['project']}' "
            f"AND [System.WorkItemType] = 'Bug' AND ([System.Title] CONTAINS '{term}' OR [System.Description] CONTAINS WORDS '{term}')")
    items = az("boards", "query", *ado_args(home), "--project", ado["project"], "--wiql", wiql) or []
    return [{"ref": f"ado:{i['id']}", "title": i.get("fields", {}).get("System.Title", ""),
             "state": i.get("fields", {}).get("System.State", "")} for i in items[:SIMILAR_LIMIT]]


def backlog(ctx: Context, ref: str, repo_name: str, bundle: str) -> dict:
    filed = load_bundle_json(bundle, "filed-backlog.json", {})
    candidates = []
    for c in backlog_candidates(bundle):
        trackers = backlog_trackers(ctx, repo_name, c)
        found = ({"recorded": filed[c["id"]]} if c["id"] in filed
                 else {"similar": {t: similar_issues(ctx, repo_name, c, ctx.repos[t]) for t in trackers}})
        candidates.append({**c, "trackers": trackers, **found})
    return {"candidates": candidates}


def finding_body(candidate: dict, found_in: str) -> str:
    where = f"`{candidate['file']}:{candidate['line']}`" if candidate.get("line") else f"`{candidate['file']}`"
    return (f"{candidate['evidence']}\n\n**Impact:** {candidate['impact']}\n\n**Fix:** {candidate['fix']}\n\n"
            f"{findings.risks_markdown(candidate.get('risks'))}**Where:** {where}\n\n"
            f"<sub>Found by /ace-review as pre-existing ({candidate['dimension']}, {candidate['severity']}) "
            f"in code {found_in} touches; filed by /factory.</sub>")


def flaw_body(candidate: dict, worked_around: str) -> str:
    return findings.flaw_issue_body(candidate, worked_around, "<sub>Found by /ace-review; filed by /factory.</sub>")


def ado_html(text: str) -> str:
    return "".join(f"<p>{html.escape(p).replace(chr(10), '<br>')}</p>" for p in text.split("\n\n"))


def ado_work_item(repo: dict, title: str, body: str, tags: list[str], work_item_type: str = "Bug") -> str:
    ado = repo["config"]["azure_devops"]
    deduped = list(dict.fromkeys([BACKLOG_TAG, *tags]))
    item = az(
        "boards", "work-item", "create", *ado_args(repo),
        "--project", ado["project"], "--type", work_item_type,
        "--title", title, "--description", ado_html(body),
        "--fields", f"System.Tags={'; '.join(deduped)}",
    )
    return ado_work_item_url(ado, item) or f"ado:{item['id']}"


def ado_bug(repo: dict, title: str, body: str, tags: list[str]) -> str:
    return ado_work_item(repo, title, body, tags, work_item_type="Bug")


def file_candidate(ctx: Context, repo_name: str, pr: dict, candidate: dict, decision: dict, home: dict) -> str:
    title = decision.get("title") or candidate["title"]
    reviewed = ctx.repos[repo_name]
    pr_ref = f"#{pr['id']}" if reviewed["public"] else pr["url"] or f"PR {pr['id']}"
    if candidate["kind"] == "flaw":
        where = (f"in {pr_ref}, `{candidate['file']}:{candidate['line']}`" if reviewed["public"] or not home["public"]
                 else "by a change in a site workspace")
        body = decision.get("body") or flaw_body(candidate, where)
        if home["public"]:
            return issue_create(ctx, title, body, [FLAW_LABEL])["issue"]
        return ado_bug(home, title, body, [FLAW_LABEL, home["name"]])
    body = decision.get("body") or finding_body(candidate, pr_ref)
    if home["public"]:
        return issue_create(ctx, title, body, [DIMENSION_LABELS.get(candidate["dimension"], "bug")])["issue"]
    return ado_bug(home, title, body, [home["name"]])


def flaw_record(ctx: Context, home: dict, ref: str) -> dict:
    if not home["public"]:
        return {"id": None, "url": ref}
    match = re.fullmatch(r"#?(\d+)|.*/issues/(\d+)", str(ref).strip())
    if not match:
        raise FactoryError(f"a design flaw kept in {CORE} is an issue of it, not {ref!r}")
    number = int(match.group(1) or match.group(2))
    return {"id": number, "url": f"https://github.com/{ctx.slug}/issues/{number}"}


def file_backlog(ctx: Context, ref: str, repo_name: str, bundle: str) -> dict:
    candidates = backlog_candidates(bundle)
    decisions = {d["id"]: d for d in load_bundle_json(bundle, "backlog.json", [])}
    if missing := [c["id"] for c in candidates if c["id"] not in decisions]:
        raise FactoryError(f"backlog.json has no decision for {', '.join(missing)}")
    if unknown := sorted(set(decisions) - {c["id"] for c in candidates}):
        raise FactoryError(f"backlog.json decides {', '.join(unknown)}, which this round does not have")
    homes = {c["id"]: backlog_home(ctx, repo_name, c, decisions[c["id"]]) for c in candidates}
    pr = find_pr(ctx, ref, repo_name)
    filed = load_bundle_json(bundle, "filed-backlog.json", {})
    flaws = load_bundle_json(bundle, "filed-flaws.json", {})
    refused = []
    for candidate in candidates:
        cid, decision = candidate["id"], decisions[candidate["id"]]
        if cid in filed:
            continue
        if decision.get("duplicate"):
            filed[cid] = {"ref": str(decision["duplicate"]), "filed": False}
        else:
            try:
                filed[cid] = {"ref": file_candidate(ctx, repo_name, pr, candidate, decision, homes[cid]), "filed": True}
            except FactoryError as e:
                refused.append({"id": cid, "error": str(e)})
                continue
        if candidate["kind"] == "flaw":
            flaws[cid] = {**flaw_record(ctx, homes[cid], filed[cid]["ref"]), "title": candidate["title"], "status": "open"}
            dump_bundle_json(bundle, "filed-flaws.json", flaws)
        dump_bundle_json(bundle, "filed-backlog.json", filed)
    return {"recorded": filed, "refused": refused}


def work_after_ship(repo: str, shipped: str, head: str, merge_commit: str | None) -> str | None:
    exclude = [f"^{merge_commit}^1"] if merge_commit else []
    try:
        commits = git(repo, "rev-list", "--topo-order", "--reverse", "--parents", head, f"^{shipped}", *exclude).split("\n")
    except FactoryError as e:
        return f"could not list the commits after ship: {e}"
    shown = []
    for line in filter(None, commits):
        sha, *parents = line.split()
        remerge = ["--remerge-diff"] if len(parents) > 1 else []
        shown.append(git(repo, "show", *remerge, "--stat", "--format=%h %s", sha, check=False).strip())
    return "\n\n".join(shown) or None


def retro_data(ctx: Context, since: str | None, mark: bool) -> dict:
    path = retro_state_path(ctx.main)
    if since is None and os.path.exists(path):
        with open(path) as fp:
            since = json.load(fp).get("last_merged_at")
    merged = json.loads(gh(ctx.main, "pr", "list", "--repo", ctx.slug, "--state", "merged", "--search", "head:factory/",
                           "--json", "number,title,headRefName,mergedAt,url,headRefOid,mergeCommit", "--limit", "200"))
    prs = []
    for pr in sorted(merged, key=lambda p: p["mergedAt"]):
        if not pr["headRefName"].startswith("factory/") or (since and pr["mergedAt"] <= since):
            continue
        comments = classify(gh_comments(ctx.main, ctx.slug, pr["number"], include_pr=True))
        reviews = [c["data"] for c in comments if c["role"] == "factory" and c["kind"] == "review"]
        ships = [r for r in reviews if r.get("verdict") == "ship"]
        after_ship = None
        if ships and ships[-1].get("head") and ships[-1]["head"] != pr["headRefOid"]:
            merge_commit = (pr.get("mergeCommit") or {}).get("oid")
            git(ctx.main, "fetch", "--quiet", "origin", f"pull/{pr['number']}/head", *([merge_commit] if merge_commit else []))
            after_ship = work_after_ship(ctx.main, ships[-1]["head"], pr["headRefOid"], merge_commit)
        prs.append({"pr": pr["url"], "title": pr["title"], "merged_at": pr["mergedAt"],
                    "rounds": [{"round": r.get("round"), "verdict": r.get("verdict"), "open": r.get("open", [])} for r in reviews],
                    "rebases": sum(1 for c in comments if c["role"] == "factory" and c["kind"] == "rebase"),
                    "stops": sum(1 for c in comments if c["role"] == "factory" and c["kind"] == "stop"),
                    "maintainer_comments": [{"author": c["author"], "at": c["at"], "url": c["url"], "body": c["body"]}
                                            for c in comments if c["role"] == "human"],
                    "changed_after_ship": after_ship})
    if mark and prs:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fp:
            json.dump({"last_merged_at": prs[-1]["merged_at"]}, fp)
    return {"since": since, "prs": prs}


# ---------------------------------------------------------------- handoffs

HANDOFF_FIELDS = {"task", "repo", "ticket", "pr_url", "branch", "head_sha", "verdict", "findings_open", "next_state", "stop_reason"}


def handoff_problems(result: dict) -> list[str]:
    problems = []
    missing, extra = HANDOFF_FIELDS - result.keys(), result.keys() - HANDOFF_FIELDS
    if missing:
        problems.append(f"missing {', '.join(sorted(missing))}")
    if extra:
        problems.append(f"unknown {', '.join(sorted(extra))}")
    if missing:
        return problems
    if result["task"] not in TASKS:
        problems.append(f"task is one of {', '.join(TASKS)}")
    if result["next_state"] not in NEXT_STATES:
        problems.append(f"next_state is one of {', '.join(NEXT_STATES)}")
    if result["verdict"] is not None and result["verdict"] not in VERDICTS:
        problems.append(f"verdict is null or one of {', '.join(VERDICTS)}")
    if not isinstance(result["findings_open"], list) or not all(isinstance(f, str) for f in result["findings_open"]):
        problems.append("findings_open is a list of finding ids")
    if result["head_sha"] is not None and not re.fullmatch(r"[0-9a-f]{40}", str(result["head_sha"])):
        problems.append("head_sha is null or a full commit sha")
    try:
        parse_ticket(str(result["ticket"]))
    except FactoryError as e:
        problems.append(str(e))
    stops = result["next_state"] in ("needs-info", "needs-human")
    if stops and not result["stop_reason"]:
        problems.append(f"next_state {result['next_state']} needs a stop_reason")
    if result["next_state"] == "promote" and result["verdict"] != "ship":
        problems.append("next_state promote needs verdict ship")
    if result["task"] == "review" and not stops and result["next_state"] != "rebase" and result["verdict"] is None:
        problems.append("a review that did not stop or defer to rebase has a verdict")
    return problems


def check_handoff(ctx: Context, path: str) -> dict:
    with open(path) as fp:
        result = json.load(fp)
    problems = handoff_problems(result)
    if problems:
        return {"valid": False, "problems": problems}
    state = ctx.state(str(result["ticket"]))
    live = state["next"]
    if live != result["next_state"]:
        return {"valid": False, "problems": [f"the task says next is {result['next_state']}, but the ticket's state says {live} ({state['why']})"],
                "state_next": live}
    return {"valid": True, "next": live, "why": state["why"]}


# ---------------------------------------------------------------- doctor

def evaluate_host_fds(maxfiles: int, num_files: int) -> dict:
    """Judge macOS host file-descriptor headroom for concurrent Docker bind-mount builds."""
    free = maxfiles - num_files
    detail = f"{num_files}/{maxfiles} open ({free} free)"
    fix = "make host-setup (or tools/setup-macos-maxfiles)"
    if free < HOST_FD_MIN_FREE:
        return {"ok": False, "detail": f"{detail}; below {HOST_FD_MIN_FREE} free-FD floor (risk of ENFILE)", "fix": fix}
    if maxfiles < HOST_FD_RECOMMENDED_MAX:
        return {
            "ok": True,
            "detail": detail,
            "warning": f"kern.maxfiles={maxfiles} is below {HOST_FD_RECOMMENDED_MAX}; concurrent Docker builds may hit ENFILE. Raise with: {fix}",
        }
    return {"ok": True, "detail": detail}


def read_darwin_fds() -> tuple[int, int] | None:
    if sys.platform != "darwin":
        return None
    try:
        maxfiles = int(run(["sysctl", "-n", "kern.maxfiles"], check=False).strip())
        num_files = int(run(["sysctl", "-n", "kern.num_files"], check=False).strip())
        return maxfiles, num_files
    except (ValueError, FactoryError):
        return None


def dev_has_flock(repo_path: str) -> bool:
    result = subprocess.run(["docker", "compose", "exec", "-T", "dev", "sh", "-c", "command -v flock >/dev/null"],
                            cwd=repo_path, capture_output=True, text=True, timeout=TIMEOUT)
    return result.returncode == 0


def doctor(ctx: Context) -> dict:
    checks = []

    def add(name: str, ok: bool, detail: str, fix: str = "", warning: str = "") -> None:
        checks.append({"check": name, "ok": ok, "detail": detail,
                       **({"fix": fix} if fix and not ok else {}),
                       **({"warning": warning} if warning else {})})

    try:
        add("gh", True, f"logged in as {gh_me(ctx.main)}, repo {ctx.slug}")
    except FactoryError as e:
        add("gh", False, str(e), "gh auth login")

    mounts = dev_container_mounts(ctx.main)
    add("ace-rs dev container", mounts is not None, "running" if mounts is not None else "not running",
        "make up (in the ace-rs checkout)")
    root, why = worktree_root(ctx.main)
    add("worktree root", True, f"{root} ({why})")
    if mounts is not None:
        # Check parent of root if root does not exist yet
        probe = root if os.path.exists(root) else os.path.dirname(root)
        seen = in_container(probe, mounts)
        add("worktree root in dev", bool(seen), seen or f"{root} is not mounted in dev",
            "use default .claude/worktrees/ or mount ACE_RS_FACTORY_WORKTREES in compose.override.yaml")
        host_git_raw = run(["git", "--version"], cwd=ctx.main, check=False)
        dev_git_raw = dev_git_version(ctx.main)
        host_ok = bool((v := parse_git_version(host_git_raw)) and v >= (2, 48))
        dev_ok = bool((v := parse_git_version(dev_git_raw)) and v >= (2, 48))
        if host_ok and dev_ok:
            add("git relative worktrees", True,
                f"supported (host {git_version_str(host_git_raw)}, dev {git_version_str(dev_git_raw)})")
        elif not host_ok:
            add("git relative worktrees", False,
                f"host git {git_version_str(host_git_raw)} < 2.48; host .git paths may not resolve inside dev",
                "upgrade host git to 2.48+ for --relative-paths")
        else:
            add("git relative worktrees", False,
                f"dev container git {git_version_str(dev_git_raw)} < 2.48; cannot read extensions.relativeworktrees",
                f"docker compose up -d --build dev (in {ctx.main})")
        has_flock = dev_has_flock(ctx.main)
        add("dev build lock (flock)", has_flock,
            f"available ({BUILD_LOCK_PATH}, timeout {build_lock_timeout()}s)" if has_flock else "flock missing in dev",
            f"install util-linux in docker/dev/Dockerfile and rebuild dev (in {ctx.main})")

    if fds := read_darwin_fds():
        fd_res = evaluate_host_fds(*fds)
        add("host file descriptors", fd_res["ok"], fd_res["detail"],
            fix=fd_res.get("fix", ""), warning=fd_res.get("warning", ""))

    sites = public_text.site_repos(ctx.main)
    for name, path in sorted(sites.items()):
        has_config = name in ctx.repos
        has_denylist = os.path.exists(os.path.join(path, public_text.DENYLIST))
        add(f"{name} factory files", has_config and has_denylist,
            f"config {'found' if has_config else 'missing'}, denylist {'found' if has_denylist else 'missing'}",
            f"commit {CONFIG} and {public_text.DENYLIST} in {name}")
        if has_dev_service(path):
            running = dev_running(path)
            add(f"{name} dev container", running,
                "running" if running else "not running",
                f"docker compose up -d --wait dev (in {path})")
            if running:
                site_dev_git = dev_git_version(path)
                site_dev_ok = bool((v := parse_git_version(site_dev_git)) and v >= (2, 48))
                add(f"{name} dev git relative worktrees", site_dev_ok,
                    f"supported (dev {git_version_str(site_dev_git)})" if site_dev_ok else
                    f"dev container git {git_version_str(site_dev_git)} < 2.48; cannot read extensions.relativeworktrees",
                    f"rebuild ace-rs-dev and run docker compose up -d --force-recreate dev (in {path})")

    try:
        terms = public_text.load_terms(ctx.main, required_denylists(ctx))
        if sites:
            add("denylists", True, f"{len(terms)} rules loaded from {', '.join(sorted(sites))}")
        else:
            add("denylists", True, "no site workspace listed in .site-workspaces", warning=(
                "no site workspace is listed in .site-workspaces, so public writes are checked against no terms: "
                "nothing but the No site detail rule keeps site or vendor names out of ace-rs"))
    except public_text.CheckError as e:
        add("denylists", False, str(e), "nothing public can be posted until this passes")

    if any(r["host"] == "azure-devops" for r in ctx.repos.values()):
        try:
            add("az", True, f"logged in as {ado_me(ado_repo_for_ticket(ctx.repos))}")
        except FactoryError as e:
            add("az", False, str(e), "az login, or set AZURE_DEVOPS_EXT_PAT to a valid PAT")

    try:
        existing = label_names(ctx)
        missing = sorted(set(LABELS) - existing)
        add("factory labels", not missing, f"missing {', '.join(missing)}" if missing else "all present",
            "factory.py labels")
        door_missing = sorted({"one-way door", "two-way door", FLAW_LABEL} - existing)
        add("review labels", not door_missing, f"missing {', '.join(door_missing)}" if door_missing else "all present",
            "create missing labels in GitHub")
    except FactoryError as e:
        add("labels", False, str(e))

    slot_info = detect_build_slots(ctx.main)
    if slot_info.get("source") == "dev-build-slot":
        add("build_slots", True,
            f"{slot_info['slots']} slot(s) (mode={slot_info.get('mode')}, max={slot_info.get('max')}, "
            f"free={slot_info.get('free_gb')} GB, reserve={slot_info.get('reserve_gb')} GB)")
    try:
        cap = max_concurrent_runs(repo_main=ctx.main)
        active = in_progress_tickets(ctx)
        names = ", ".join(f"#{a['ticket']}" if a["ticket"].isdigit() else a["ticket"] for a in active) or "none"
        warn = f"at concurrency cap ({len(active)}/{cap}): wait before claiming another ticket" if len(active) >= cap else ""
        add("concurrency", True, f"{len(active)}/{cap} in progress ({names})", warning=warn)
    except FactoryError as e:
        add("concurrency", True, f"could not check active tickets: {e}", warning=str(e))

    return {"ok": all(c["ok"] for c in checks), "warnings": [c["check"] for c in checks if "warning" in c], "checks": checks}


# ---------------------------------------------------------------- model tiering

MODELS_CONFIG_REL = os.path.join("local", "factory", "models.toml")

DEFAULT_MODEL_TIERS: dict[str, dict[str, str | None]] = {
    "heavy": {"model": "inherit", "reasoning_effort": None},
    "standard": {"model": "auto-standard", "reasoning_effort": None},
    "fast": {"model": "auto-fast", "reasoning_effort": None},
}

# Default abstract tier for each factory phase and /ace-review subagent role.
# "inline" means the orchestrator runs the task directly without spawning a subagent.
DEFAULT_TASK_TIERS: dict[str, str] = {
    "implement": "heavy",
    "rework": "heavy",
    "review": "heavy",
    "rebase": "standard",
    "review_dimension": "heavy",
    "review_fixes": "heavy",
    "verify_single": "heavy",
    "verify_batch": "standard",
    "backlog_triage": "fast",
    "promote": "inline",
}


def models_config(repo_main: str) -> dict:
    """Resolve abstract capability tiers (heavy/standard/fast) and per-task assignments.

    Reads optional git-ignored local/factory/models.toml when present so each developer can map
    tiers to their own harness and models; otherwise returns harness-agnostic auto defaults.
    """
    cfg_path = os.path.join(repo_main, MODELS_CONFIG_REL)
    tiers = {name: dict(spec) for name, spec in DEFAULT_MODEL_TIERS.items()}
    task_tiers = dict(DEFAULT_TASK_TIERS)
    task_overrides: dict[str, dict[str, str | None]] = {}
    source = "default"

    if os.path.isfile(cfg_path):
        source = MODELS_CONFIG_REL
        try:
            with open(cfg_path, "rb") as fp:
                raw = tomllib.load(fp)
        except (OSError, tomllib.TOMLDecodeError) as e:
            raise FactoryError(f"failed to read {cfg_path}: {e}") from e
        if not isinstance(raw, dict):
            raise FactoryError(f"{cfg_path}: top-level document must be a TOML table")

        raw_tiers = raw.get("tiers", {})
        if not isinstance(raw_tiers, dict):
            raise FactoryError(f"{cfg_path}: [tiers] must be a table")
        for tier_name, spec in raw_tiers.items():
            if tier_name not in DEFAULT_MODEL_TIERS:
                known = ", ".join(sorted(DEFAULT_MODEL_TIERS))
                raise FactoryError(f"{cfg_path}: unknown tier {tier_name!r} (expected one of: {known})")
            if isinstance(spec, str):
                tiers[tier_name] = {"model": spec, "reasoning_effort": None}
            elif isinstance(spec, dict):
                model = spec.get("model", tiers[tier_name]["model"])
                effort = spec.get("reasoning_effort", tiers[tier_name]["reasoning_effort"])
                if not isinstance(model, str) or not model.strip():
                    raise FactoryError(f"{cfg_path}: [tiers.{tier_name}].model must be a non-empty string")
                if effort is not None and (not isinstance(effort, str) or not effort.strip()):
                    raise FactoryError(f"{cfg_path}: [tiers.{tier_name}].reasoning_effort must be a non-empty string")
                tiers[tier_name] = {"model": model.strip(), "reasoning_effort": effort.strip() if effort else None}
            else:
                raise FactoryError(f"{cfg_path}: [tiers.{tier_name}] must be a table or model string")

        raw_tasks = raw.get("tasks", {})
        if not isinstance(raw_tasks, dict):
            raise FactoryError(f"{cfg_path}: [tasks] must be a table")
        for task_name, spec in raw_tasks.items():
            if task_name not in DEFAULT_TASK_TIERS:
                known = ", ".join(sorted(DEFAULT_TASK_TIERS))
                raise FactoryError(f"{cfg_path}: unknown task {task_name!r} (expected one of: {known})")
            if isinstance(spec, str):
                if spec not in DEFAULT_MODEL_TIERS and spec != "inline":
                    known = ", ".join([*sorted(DEFAULT_MODEL_TIERS), "inline"])
                    raise FactoryError(f"{cfg_path}: tasks.{task_name} refers to unknown tier {spec!r} (expected one of: {known})")
                task_tiers[task_name] = spec
            elif isinstance(spec, dict):
                base_tier = spec.get("tier", task_tiers[task_name])
                if base_tier not in DEFAULT_MODEL_TIERS and base_tier != "inline":
                    raise FactoryError(f"{cfg_path}: tasks.{task_name}.tier {base_tier!r} is unknown")
                model = spec.get("model")
                effort = spec.get("reasoning_effort")
                if model is not None and (not isinstance(model, str) or not model.strip()):
                    raise FactoryError(f"{cfg_path}: tasks.{task_name}.model must be a non-empty string")
                if effort is not None and (not isinstance(effort, str) or not effort.strip()):
                    raise FactoryError(f"{cfg_path}: tasks.{task_name}.reasoning_effort must be a non-empty string")
                task_tiers[task_name] = base_tier
                task_overrides[task_name] = {
                    "model": model.strip() if model else None,
                    "reasoning_effort": effort.strip() if effort else None,
                }
            else:
                raise FactoryError(f"{cfg_path}: tasks.{task_name} must be a tier name or table")

    tasks: dict[str, dict[str, str | None]] = {}
    for task_name, tier_name in task_tiers.items():
        if tier_name == "inline" and task_name not in task_overrides:
            tasks[task_name] = {"tier": "inline", "model": None, "reasoning_effort": None}
            continue
        base = tiers.get(tier_name, {"model": "inherit", "reasoning_effort": None})
        override = task_overrides.get(task_name, {})
        tasks[task_name] = {
            "tier": tier_name,
            "model": override.get("model") or base["model"],
            "reasoning_effort": override["reasoning_effort"] if override.get("reasoning_effort") is not None else base["reasoning_effort"],
        }

    return {
        "source": source,
        "config_path": cfg_path,
        "tiers": tiers,
        "tasks": tasks,
    }


# ---------------------------------------------------------------- main

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("doctor")
    sub.add_parser("models")
    sub.add_parser("labels")
    command = sub.add_parser("ready")
    command.add_argument("--max-concurrent", type=int, default=None)
    command = sub.add_parser("stale")
    command.add_argument("--requeue", action="store_true", help="add factory:ready to tickets whose promoted PR needs rebase")
    for name in ("ticket", "state", "promote"):
        sub.add_parser(name).add_argument("ticket")
    command = sub.add_parser("worktree-remove")
    command.add_argument("ticket")
    command.add_argument("--repo", default=None, help="remove only one repo's worktree (default: all repos for this ticket)")
    command.add_argument("--discard", action="store_true", help="skip clean/pushed checks when removing one repo's worktree (requires --repo)")
    command = sub.add_parser("claim")
    command.add_argument("ticket")
    command.add_argument("--max-concurrent", type=int, default=None)
    command.add_argument("--force", action="store_true", help="claim even if the concurrency cap is reached")
    command = sub.add_parser("release")
    command.add_argument("ticket")
    command.add_argument("--to", required=True, choices=sorted(STOP_LABELS))
    command.add_argument("--body-file")
    command.add_argument("--repo", help="the repo whose PR stopped (default: the one the ticket's state names)")
    command = sub.add_parser("worktree")
    command.add_argument("ticket")
    command.add_argument("--slug")
    command.add_argument("--repo", action="append", default=[], help="repo(s) to create worktrees for (default: ace-rs)")
    command.add_argument("--internal", action="append", default=[], help="alias for --repo (site workspace name)")
    command = sub.add_parser("base-check")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    command = sub.add_parser("checks")
    command.add_argument("ticket")
    command.add_argument("--repo", required=True)
    command = sub.add_parser("verify")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    command.add_argument("--no-cache", action="store_true")
    command = sub.add_parser("push")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    for name in ("pr-create", "pr-body"):
        command = sub.add_parser(name)
        command.add_argument("ticket")
        command.add_argument("--repo", default=CORE)
        command.add_argument("--body-file", required=True)
    sub.choices["pr-create"].add_argument("--title", required=True)
    command = sub.add_parser("pr-asset")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    command.add_argument("--file", required=True)
    command.add_argument("--name", default=None)
    command.add_argument("--alt", default=None)
    command = sub.add_parser("pr-draft")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    command = sub.add_parser("pr-labels")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    command.add_argument("--add", action="append", default=[])
    command.add_argument("--remove", action="append", default=[])
    command = sub.add_parser("comment")
    command.add_argument("ticket")
    command.add_argument("--kind", required=True, choices=[k for k in KINDS if k != "review"])
    where = command.add_mutually_exclusive_group(required=True)
    where.add_argument("--repo")
    where.add_argument("--on-ticket", action="store_true")
    command.add_argument("--body-file", required=True)
    command = sub.add_parser("post-review")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    command.add_argument("--bundle", required=True)
    for name in ("backlog", "file-backlog"):
        command = sub.add_parser(name)
        command.add_argument("ticket")
        command.add_argument("--repo", default=CORE)
        command.add_argument("--bundle", required=True)
    command = sub.add_parser("comments")
    command.add_argument("ticket")
    command.add_argument("--repo", default=CORE)
    sub.add_parser("handoff").add_argument("file")
    command = sub.add_parser("issue-create")
    command.add_argument("--repo", default=CORE, help="target tracker repo (default: ace-rs, or a site workspace name)")
    command.add_argument("--type", dest="work_item_type", default=None, help="work-item type for trackers that use them (Azure DevOps default: Task)")
    command.add_argument("--dedupe", default=None, help="skip creating an issue if an open one in the target tracker already contains this substring")
    command.add_argument("--title", required=True)
    command.add_argument("--body-file", required=True)
    command.add_argument("--label", action="append", default=[])
    command = sub.add_parser("retro-data")
    command.add_argument("--since", help="ISO date; default: where the last retro --mark stopped")
    command.add_argument("--mark", action="store_true", help="record the newest PR seen, so the next retro starts after it")
    args = parser.parse_args()

    try:
        ctx = Context()
        if args.command == "doctor":
            result = doctor(ctx)
        elif args.command == "models":
            result = models_config(ctx.main)
        elif args.command == "labels":
            result = ensure_labels(ctx)
        elif args.command == "ready":
            result = ready(ctx, max_concurrent=args.max_concurrent)
        elif args.command == "stale":
            result = stale_prs(ctx, requeue=args.requeue)
        elif args.command == "ticket":
            result = ctx.read(args.ticket)
        elif args.command == "state":
            result = ctx.state(args.ticket)
        elif args.command == "claim":
            result = claim(ctx, args.ticket, max_concurrent=args.max_concurrent, force=args.force)
        elif args.command == "release":
            result = release(ctx, args.ticket, args.to, read_body(args.body_file) if args.body_file else None, args.repo)
        elif args.command == "worktree":
            repos = args.repo + ([CORE] + args.internal if args.internal and not args.repo else args.internal)
            result = create_worktree(ctx, args.ticket, args.slug, repos)
        elif args.command == "worktree-remove":
            result = remove_worktree(ctx, args.ticket, repo_name=args.repo, discard=args.discard)
        elif args.command == "base-check":
            result = ticket_base_check(ctx, args.ticket, args.repo)
        elif args.command == "checks":
            result = run_checks(ctx, args.ticket, args.repo)
        elif args.command == "verify":
            result = verify_worktree(ctx, args.ticket, args.repo, no_cache=args.no_cache)
        elif args.command == "push":
            result = push(ctx, args.ticket, args.repo)
        elif args.command == "pr-create":
            result = pr_create(ctx, args.ticket, args.repo, args.title, read_body(args.body_file))
        elif args.command == "pr-body":
            result = pr_body(ctx, args.ticket, args.repo, read_body(args.body_file))
        elif args.command == "pr-asset":
            result = pr_asset(ctx, args.ticket, args.repo, args.file, name=args.name, alt=args.alt)
        elif args.command == "pr-draft":
            result = pr_draft(ctx, args.ticket, args.repo)
        elif args.command == "comment":
            result = post_comment(ctx, args.ticket, args.kind, read_body(args.body_file), None if args.on_ticket else args.repo)
        elif args.command == "pr-labels":
            result = pr_labels(ctx, args.ticket, args.repo, args.add, args.remove)
        elif args.command == "backlog":
            result = backlog(ctx, args.ticket, args.repo, args.bundle)
        elif args.command == "file-backlog":
            result = file_backlog(ctx, args.ticket, args.repo, args.bundle)
        elif args.command == "post-review":
            result = post_review(ctx, args.ticket, args.repo, args.bundle)
        elif args.command == "comments":
            result = {"human_comments": find_pr(ctx, args.ticket, args.repo)["progress"]["human_comments"]}
        elif args.command == "promote":
            result = promote(ctx, args.ticket)
        elif args.command == "issue-create":
            result = issue_create(
                ctx, args.title, read_body(args.body_file), args.label,
                repo_name=args.repo, work_item_type=args.work_item_type, dedupe=args.dedupe,
            )
        elif args.command == "retro-data":
            result = retro_data(ctx, args.since, args.mark)
        else:
            result = check_handoff(ctx, args.file)
    except (FactoryError, public_text.CheckError) as e:
        print(json.dumps({"ok": False, "error": str(e)}, indent=2))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok", True) and result.get("valid", True) else 1


if __name__ == "__main__":
    sys.exit(main())
