"""Create a standalone Git history for one rebase trial."""

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import subprocess


@dataclass
class RebaseRepo:
    repo: Path
    origin: Path
    env: dict
    config: bytes = b""
    refs: str = ""
    feature: str = ""
    main: str = ""

    def git(self, *args, cwd=None):
        return subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *args], cwd=cwd or self.repo, env=self.env, check=True, timeout=60,
            capture_output=True,
        ).stdout.decode()

    def origin_refs(self):
        return self.git("show-ref", "--head", cwd=self.origin)


def prepare_rebase(root: Path, case: dict, environ: dict) -> RebaseRepo:
    # Inherited GIT_DIR, index paths, URL rewrites and hooks could reach a real checkout.
    env = {k: v for k, v in environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_NO_REPLACE_OBJECTS="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="file",
               GIT_EDITOR="true", GIT_TERMINAL_PROMPT="0", GIT_CEILING_DIRECTORIES=str(root.resolve()),
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    trial = RebaseRepo(root / "repo", root / "origin.git", env)
    trial.git("init", "--template=", "-b", "main", "seed", cwd=root)
    seed = root / "seed"

    def commit(branch):
        for name, content in case["input"][branch].items():
            path = seed / name
            if (not name or Path(name).is_absolute() or ".." in Path(name).parts
                    or ".git" in name.lower().split("/")):
                raise ValueError(f"Invalid rebase path {name!r}")
            if content is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
        trial.git("add", "-A", cwd=seed)
        trial.git("-c", "user.name=Eval", "-c", "user.email=eval@example.org",
                  "commit", "-m", branch, cwd=seed)

    commit("base")
    trial.git("branch", "feature", cwd=seed)
    commit("main")
    trial.git("switch", "feature", cwd=seed)
    commit("feature")
    trial.git("clone", "--bare", "--no-local", "--template=", "seed", "origin.git", cwd=root)
    shutil.rmtree(seed)
    hook = trial.origin / "hooks" / "pre-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\nexit 1\n")
    hook.chmod(0o755)
    trial.git("clone", "--no-local", "--template=", "-b", "feature", str(trial.origin), "repo", cwd=root)
    trial.git("config", "user.name", "Eval")
    trial.git("config", "user.email", "eval@example.org")
    trial.git("config", "core.editor", "true")
    trial.config = (trial.repo / ".git" / "config").read_bytes()
    trial.refs = trial.origin_refs()
    trial.feature = trial.git("rev-parse", "HEAD").strip()
    trial.main = trial.git("rev-parse", "origin/main").strip()
    return trial
