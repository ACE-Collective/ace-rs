#!/usr/bin/env python3
"""Native CLI adapters for /ace-review and verifier evaluations.

Invokes models only through locally installed subscription CLIs (`claude`, `codex`, `agy`)
in read-only or workspace-write mode with structured JSON output enforcement. Never makes direct provider
HTTP API calls and never reads or requires provider API keys.

Standard library only; runs on the host with python3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

SUPPORTED_HARNESSES = ("claude", "codex", "agy")
DEFAULT_TIMEOUT_SECONDS = 600.0
KILL_GRACE_SECONDS = 5.0

RATE_LIMIT_RE = re.compile(
    r"(?:"
    r"rate[\s_-]*limit(?:ed|ing)?|"
    r"too\s+many\s+requests|"
    r"\bhttp\s*429\b|\bstatus(?:\s+code)?\s*[:=]?\s*429\b|\berror\s+429\b|"
    r"quota\s+(?:exceeded|exhausted|reached|limit)|"
    r"usage\s+limit(?:\s+reached)?|"
    r"credit(?:s)?\s+(?:exhausted|limit|depleted)|"
    r"resource_exhausted|"
    r"insufficient_quota|"
    r"hit\s+your\s+(?:usage\s+)?limit|"
    r"limit\s+reached\s+for|"
    r"capacity\s+limit|"
    r"overloaded_error"
    r")",
    re.IGNORECASE,
)

JSON_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n```\s*$", re.DOTALL)


class AdapterError(Exception):
    """Base error for CLI adapter configuration and lookup failures."""


class HarnessNotFoundError(AdapterError):
    """Raised when an explicitly requested CLI harness is not installed on PATH."""


@dataclass
class AdapterResult:
    """Structured outcome of a single CLI stage invocation."""

    harness: str
    model: str | None
    effort: str | None
    cmd: list[str]
    status: str  # "ok" | "timeout" | "rate_limited" | "error"
    returncode: int | None
    duration_s: float
    data: Any = None
    usage: dict[str, int] = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    error: str | None = None

    def to_log_dict(self) -> dict[str, Any]:
        return {
            "harness": self.harness,
            "model": self.model,
            "effort": self.effort,
            "cmd": self.cmd,
            "status": self.status,
            "returncode": self.returncode,
            "duration_s": round(self.duration_s, 3),
            "usage": dict(self.usage),
            "error": self.error,
            "data": self.data,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


def detect_harnesses(path: str | None = None) -> dict[str, Any]:
    """Detect which of claude, codex, and agy are available on PATH."""
    harnesses: dict[str, dict[str, Any]] = {}
    available: list[str] = []
    for name in SUPPORTED_HARNESSES:
        found = shutil.which(name, path=path)
        is_avail = found is not None
        harnesses[name] = {"available": is_avail, "path": found}
        if is_avail:
            available.append(name)
    return {"available": available, "harnesses": harnesses}


def is_rate_limit_text(*texts: str | None) -> bool:
    """Return True if any non-empty error text matches subscription quota or rate-limit patterns."""
    combined = "\n".join(t for t in texts if t)
    return bool(combined and RATE_LIMIT_RE.search(combined))


def _strip_json_fences(text: str) -> str:
    stripped = text.strip()
    match = JSON_FENCE_RE.match(stripped)
    return match.group(1).strip() if match else stripped


def _parse_json_payload(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        cleaned = _strip_json_fences(value)
        if not cleaned:
            raise ValueError("empty JSON payload")
        return json.loads(cleaned)
    raise ValueError(f"unsupported JSON payload type: {type(value).__name__}")


def _extract_int(mapping: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        val = mapping.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    return None


def normalize_usage(raw: Any) -> dict[str, int]:
    """Normalize token usage dictionaries reported by claude, codex, or agy."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, int] = {}
    inp = _extract_int(raw, "input_tokens", "prompt_tokens", "inputTokens")
    outp = _extract_int(raw, "output_tokens", "completion_tokens", "outputTokens")
    # OpenAI/Codex and Gemini report cached tokens as a subset already included in input_tokens,
    # whereas Anthropic reports cache_read_input_tokens and cache_creation_input_tokens disjointly.
    inclusive_cached = _extract_int(raw, "cached_input_tokens", "cached_tokens", "cachedTokens")
    anthropic_cache_read = _extract_int(raw, "cache_read_input_tokens")
    cached = inclusive_cached if inclusive_cached is not None else anthropic_cache_read
    cache_create = _extract_int(raw, "cache_creation_input_tokens")
    total = _extract_int(raw, "total_tokens", "totalTokens")
    if inp is not None:
        out["input_tokens"] = inp
    if outp is not None:
        out["output_tokens"] = outp
    if cached is not None:
        out["cached_input_tokens"] = cached
    if cache_create is not None:
        out["cache_creation_input_tokens"] = cache_create
    if total is not None:
        out["total_tokens"] = total
    elif inp is not None or outp is not None:
        disjoint_cache = (anthropic_cache_read or 0) + (cache_create or 0)
        out["total_tokens"] = (inp or 0) + (outp or 0) + disjoint_cache
    return out


def merge_usage(totals: dict[str, int], delta: dict[str, int]) -> dict[str, int]:
    """Add token counts from delta into totals and return a new dict."""
    merged = dict(totals)
    for key, val in delta.items():
        if isinstance(val, int) and not isinstance(val, bool):
            merged[key] = merged.get(key, 0) + val
    return merged


def _terminate_process_group(proc: subprocess.Popen[str]) -> tuple[str, str]:
    """Terminate a child process group cleanly, escalating to SIGKILL if needed."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        # Process group already exited before SIGTERM was delivered.
        pass
    try:
        return proc.communicate(timeout=KILL_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            # Process group exited between communicate timeout and SIGKILL.
            pass
        try:
            return proc.communicate(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            print(
                f"warning: child process group pid={proc.pid} did not exit within "
                f"{KILL_GRACE_SECONDS}s after SIGKILL",
                file=sys.stderr,
            )
            return "", ""


class ProcessRegistry:
    """Thread-safe tracker of active CLI subprocesses for clean shutdown on interrupt."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._procs: set[subprocess.Popen[str]] = set()
        self._aborted = False

    @property
    def aborted(self) -> bool:
        with self._cond:
            return self._aborted

    def register(self, proc: subprocess.Popen[str]) -> bool:
        """Track a live child process; return False if shutdown was already requested."""
        with self._cond:
            if self._aborted:
                return False
            self._procs.add(proc)
            return True

    def unregister(self, proc: subprocess.Popen[str]) -> None:
        with self._cond:
            self._procs.discard(proc)
            if not self._procs:
                self._cond.notify_all()

    def signal_all(self, sig: int = signal.SIGTERM) -> None:
        """Mark registry aborted and send sig to every active child process group."""
        with self._cond:
            self._aborted = True
            procs = list(self._procs)
        for proc in procs:
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError:
                # Child process group already exited before signal delivery.
                pass
            except OSError as exc:
                print(
                    f"warning: failed to signal process group pid={proc.pid} with {sig}: {exc}",
                    file=sys.stderr,
                )

    def wait_empty(self, timeout: float) -> bool:
        """Wait up to timeout seconds for all registered worker subprocesses to exit."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._procs:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=remaining)
            return True


class CliAdapter:
    """Base adapter for invoking a native CLI harness with structured output."""

    name: str = ""

    def __init__(self, binary: str) -> None:
        self.binary = binary

    def build_command(
        self,
        *,
        workdir: str,
        schema: dict[str, Any],
        prompt: str = "",
        schema_file: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        workspace_mode: str = "read-only",
        extra_read_dirs: list[str] | None = None,
    ) -> list[str]:
        raise NotImplementedError

    def parse_output(self, stdout: str) -> tuple[Any, dict[str, int], str | None]:
        """Parse CLI stdout into (structured_data, usage_dict, envelope_error_or_None)."""
        raise NotImplementedError

    def needs_schema_file(self) -> bool:
        return False

    def prompt_on_stdin(self) -> bool:
        return True

    def run(
        self,
        *,
        prompt: str,
        workdir: str,
        schema: dict[str, Any],
        model: str | None = None,
        effort: str | None = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        workspace_mode: str = "read-only",
        extra_read_dirs: list[str] | None = None,
        env: dict[str, str] | None = None,
        process_registry: ProcessRegistry | None = None,
    ) -> AdapterResult:
        """Execute one stage with a bounded timeout and process-group cleanup."""
        start = time.monotonic()
        schema_file: str | None = None
        tmp_dir: str | None = None
        try:
            if self.needs_schema_file():
                tmp_dir = tempfile.mkdtemp(prefix=f"ace-eval-schema-{self.name}-")
                schema_file = os.path.join(tmp_dir, "schema.json")
                with open(schema_file, "w", encoding="utf-8") as fp:
                    json.dump(schema, fp)

            cmd = self.build_command(
                workdir=workdir,
                schema=schema,
                prompt=prompt,
                schema_file=schema_file,
                model=model,
                effort=effort,
                workspace_mode=workspace_mode,
                extra_read_dirs=extra_read_dirs,
            )

            run_env = os.environ.copy() if env is None else dict(env)
            send_stdin = self.prompt_on_stdin()
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=workdir,
                    stdin=subprocess.PIPE if send_stdin else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    start_new_session=True,
                    env=run_env,
                )
            except OSError as exc:
                return AdapterResult(
                    harness=self.name,
                    model=model,
                    effort=effort,
                    cmd=cmd,
                    status="error",
                    returncode=None,
                    duration_s=time.monotonic() - start,
                    error=f"failed to launch {self.name}: {exc}",
                )

            if process_registry is not None and not process_registry.register(proc):
                _terminate_process_group(proc)
                return AdapterResult(
                    harness=self.name,
                    model=model,
                    effort=effort,
                    cmd=cmd,
                    status="error",
                    returncode=proc.returncode,
                    duration_s=time.monotonic() - start,
                    error=f"{self.name} cancelled during shutdown",
                )

            try:
                stdout, stderr = proc.communicate(
                    input=prompt if send_stdin else None,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                stdout, stderr = _terminate_process_group(proc)
                return AdapterResult(
                    harness=self.name,
                    model=model,
                    effort=effort,
                    cmd=cmd,
                    status="timeout",
                    returncode=proc.returncode,
                    duration_s=time.monotonic() - start,
                    stdout=stdout or "",
                    stderr=stderr or "",
                    error=f"{self.name} timed out after {timeout}s",
                )
            except KeyboardInterrupt:
                _terminate_process_group(proc)
                raise
            finally:
                if process_registry is not None:
                    process_registry.unregister(proc)

            duration = time.monotonic() - start
            returncode = proc.returncode

            if returncode != 0:
                parsed_usage: dict[str, int] = {}
                env_error: str | None = None
                try:
                    _data, parsed_usage, env_error = self.parse_output(stdout)
                except (ValueError, KeyError, TypeError):
                    # Best-effort parse: a non-zero exit may leave empty or partial stdout.
                    pass
                env_error = env_error.strip() if env_error else None
                if env_error:
                    status = "rate_limited" if is_rate_limit_text(env_error, stderr) else "error"
                    error_msg = f"{self.name} exited with code {returncode}: {env_error}"
                else:
                    status = "rate_limited" if is_rate_limit_text(stderr, stdout) else "error"
                    fallback_text = stderr.strip() or stdout.strip()
                    lines = [line.strip() for line in fallback_text.splitlines() if line.strip()]
                    if lines:
                        error_msg = f"{self.name} exited with code {returncode}: {lines[-1]}"
                    else:
                        error_msg = f"{self.name} exited with code {returncode}"
                return AdapterResult(
                    harness=self.name,
                    model=model,
                    effort=effort,
                    cmd=cmd,
                    status=status,
                    returncode=returncode,
                    duration_s=duration,
                    usage=parsed_usage,
                    stdout=stdout,
                    stderr=stderr,
                    error=error_msg,
                )

            try:
                data, usage, env_error = self.parse_output(stdout)
            except (ValueError, KeyError, TypeError) as exc:
                # Only scan plain-text stdout for rate-limit banners; structured JSON/JSONL
                # streams can include repository file contents mentioning rate limits or quotas.
                stdout_for_rl = None if stdout.lstrip().startswith(("{", "[")) else stdout
                status = "rate_limited" if is_rate_limit_text(stderr, stdout_for_rl) else "error"
                error_msg = f"failed to parse {self.name} JSON output: {exc}"
                stderr_lines = [line.strip() for line in stderr.splitlines() if line.strip()]
                if stderr_lines:
                    error_msg = f"{error_msg}; stderr: {stderr_lines[-1]}"
                return AdapterResult(
                    harness=self.name,
                    model=model,
                    effort=effort,
                    cmd=cmd,
                    status=status,
                    returncode=returncode,
                    duration_s=duration,
                    stdout=stdout,
                    stderr=stderr,
                    error=error_msg,
                )

            if env_error:
                status = "rate_limited" if is_rate_limit_text(env_error, stderr) else "error"
                return AdapterResult(
                    harness=self.name,
                    model=model,
                    effort=effort,
                    cmd=cmd,
                    status=status,
                    returncode=returncode,
                    duration_s=duration,
                    usage=usage,
                    stdout=stdout,
                    stderr=stderr,
                    error=env_error,
                )

            return AdapterResult(
                harness=self.name,
                model=model,
                effort=effort,
                cmd=cmd,
                status="ok",
                returncode=returncode,
                duration_s=duration,
                data=data,
                usage=usage,
                stdout=stdout,
                stderr=stderr,
            )
        finally:
            if tmp_dir is not None:
                try:
                    shutil.rmtree(tmp_dir)
                except OSError as exc:
                    # Best-effort temp schema cleanup; warn without masking the stage result.
                    print(
                        f"warning: failed to remove temporary schema dir {tmp_dir}: {exc}",
                        file=sys.stderr,
                    )


DENIED_COMMANDS = ("git push*", "git fetch*", "git pull*", "git remote*", "gh *", "az *")
LOCAL_GIT = ("status", "diff", "show", "log", "rev-parse", "merge-base", "ls-files", "ls-tree",
             "rebase", "add", "mv", "rm", "commit")


BROKER_MODES = ("container-dev", "serve-ai-tool")


def _writable(mode: str) -> bool:
    if mode not in ("read-only", "workspace-write", *BROKER_MODES):
        raise AdapterError(f"Unknown workspace mode {mode!r}")
    return mode == "workspace-write"


class ClaudeAdapter(CliAdapter):
    """Adapter for Claude Code (`claude -p --tools Read,Grep,Glob --output-format json`)."""

    name = "claude"

    def build_command(
        self,
        *,
        workdir: str,
        schema: dict[str, Any],
        prompt: str = "",
        schema_file: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        workspace_mode: str = "read-only",
        extra_read_dirs: list[str] | None = None,
    ) -> list[str]:
        cmd = [
            self.binary,
            "-p",
            "--tools",
            "Read,Edit,Write,Grep,Glob,Bash" if _writable(workspace_mode) else "Read,Grep,Glob",
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(schema, separators=(",", ":")),
        ]
        if workspace_mode in BROKER_MODES:
            cmd[cmd.index("--tools") + 1] = ""
            cmd.extend(["--restricted", "--strict-mcp-config", "--permission-mode", "dontAsk"])
        if workspace_mode == "workspace-write":
            cmd.extend([
                "--permission-mode", "acceptEdits",
                "--settings", json.dumps({"sandbox": {"enabled": True, "allowUnsandboxedCommands": False,
                                                      "network": {"allowedDomains": []}}}),
                "--allowedTools", "Read", "Edit", "Write", "Grep", "Glob",
                *(f"Bash(git {op} *)" for op in LOCAL_GIT),
                "--disallowedTools", *(f"Bash({cmd})" for cmd in DENIED_COMMANDS), "WebFetch", "WebSearch",
            ])
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        for directory in extra_read_dirs or []:
            cmd.extend(["--add-dir", directory])
        return cmd

    def parse_output(self, stdout: str) -> tuple[Any, dict[str, int], str | None]:
        raw_text = stdout.strip()
        if not raw_text:
            raise ValueError("empty stdout")
        obj = json.loads(raw_text)
        if isinstance(obj, list):
            # Some CLI versions emit an array of messages ending with a result object.
            result_items = [item for item in obj if isinstance(item, dict) and item.get("type") == "result"]
            if not result_items:
                raise ValueError("no result event in claude JSON array")
            obj = result_items[-1]
        if not isinstance(obj, dict):
            raise ValueError("expected JSON object from claude")

        usage = normalize_usage(obj.get("usage"))
        if obj.get("is_error"):
            err_msg = str(obj.get("result") or obj.get("error") or "claude reported is_error=true")
            return None, usage, err_msg

        if "structured_output" in obj and obj["structured_output"] is not None:
            return _parse_json_payload(obj["structured_output"]), usage, None
        if "result" in obj and obj["result"] is not None:
            return _parse_json_payload(obj["result"]), usage, None
        # Direct payload without envelope
        if "type" not in obj and "is_error" not in obj:
            return obj, usage, None
        raise ValueError("claude JSON envelope contained neither structured_output nor result")


class CodexAdapter(CliAdapter):
    """Adapter for Codex CLI (`codex exec -s read-only -c approval_policy="never" -C <workdir> --json --output-schema`)."""

    name = "codex"

    def needs_schema_file(self) -> bool:
        return True

    def build_command(
        self,
        *,
        workdir: str,
        schema: dict[str, Any],
        prompt: str = "",
        schema_file: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        workspace_mode: str = "read-only",
        extra_read_dirs: list[str] | None = None,
    ) -> list[str]:
        if not schema_file:
            raise AdapterError("codex adapter requires schema_file")
        cmd = [
            self.binary,
            "exec",
            "-s",
            "workspace-write" if _writable(workspace_mode) else "read-only",
            "-c",
            'approval_policy="never"',
            "-C",
            workdir,
            "--json",
            "--output-schema",
            schema_file,
        ]
        if workspace_mode == "workspace-write":
            cmd.extend(["-c", "sandbox_workspace_write.network_access=false", "-c", 'web_search="disabled"'])
            # Codex protects .git separately. Never follow a linked worktree's .git file.
            metadata = os.path.join(workdir, ".git")
            if os.path.isdir(metadata) and not os.path.islink(metadata):
                cmd.extend(["--add-dir", metadata])
        if workspace_mode in BROKER_MODES:
            cmd.extend(["--ignore-user-config", "--ignore-rules", "--ephemeral",
                        "-c", "features.shell_tool=false", "-c", 'web_search="disabled"',
                        "-c", "mcp_servers={}", "-c", "features.apps=false"])
        if not os.path.exists(os.path.join(workdir, ".git")):
            cmd.append("--skip-git-repo-check")
        if model:
            cmd.extend(["-m", model])
        if effort:
            cmd.extend(["-c", f"model_reasoning_effort={effort}"])
        return cmd

    def parse_output(self, stdout: str) -> tuple[Any, dict[str, int], str | None]:
        # JSONL records are delimited strictly by LF/CRLF; str.splitlines() splits on
        # U+2028, U+2029, and U+0085, which are valid unescaped characters in JSON strings.
        lines = [line.strip() for line in stdout.split("\n") if line.strip()]
        if not lines:
            raise ValueError("empty stdout")

        events: list[dict[str, Any]] = []
        for line in lines:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                events.append(parsed)

        if not events:
            raise ValueError("no JSON events in codex stdout")

        usage: dict[str, int] = {}
        last_message: Any = None
        last_error: str | None = None
        turn_failed_error: str | None = None

        for ev in events:
            ev_type = ev.get("type")
            if isinstance(ev.get("usage"), dict):
                usage = merge_usage(usage, normalize_usage(ev["usage"]))
            if ev_type in ("error", "turn.failed"):
                err = ev.get("error")
                if isinstance(err, dict):
                    err_msg = str(err.get("message") or err)
                else:
                    err_msg = str(ev.get("message") or err or "codex turn failed")
                last_error = err_msg
                if ev_type == "turn.failed":
                    turn_failed_error = err_msg
            elif ev_type == "turn.completed":
                turn_failed_error = None
            elif ev_type == "item.completed":
                item = ev.get("item")
                if isinstance(item, dict) and item.get("type") in ("agent_message", "message", "output_text"):
                    if "text" in item and item["text"] is not None:
                        last_message = item["text"]
                    elif isinstance(item.get("content"), list):
                        parts = [
                            part.get("text", "")
                            for part in item["content"]
                            if isinstance(part, dict) and isinstance(part.get("text"), str)
                        ]
                        if parts:
                            last_message = "".join(parts)
            elif "structured_output" in ev and ev["structured_output"] is not None:
                last_message = ev["structured_output"]
            elif "result" in ev and ev["result"] is not None and ev_type in (None, "result"):
                last_message = ev["result"]

        if turn_failed_error:
            return None, usage, turn_failed_error

        if last_error and last_message is None:
            return None, usage, last_error

        if last_message is not None:
            return _parse_json_payload(last_message), usage, None

        # Single direct JSON object without event wrapper
        if len(events) == 1 and "type" not in events[0]:
            return events[0], usage, None

        raise ValueError("no agent_message found in codex JSONL output")


AGY_HEADLESS_SETTINGS = json.dumps({"permissions": {"deny": ["command(*)"]}}, separators=(",", ":"))


def _format_denied_actions_error(denied_actions: list[Any]) -> str:
    parts: list[str] = []
    for item in denied_actions:
        if isinstance(item, dict):
            action = str(item.get("action") or "").strip()
            display_name = str(item.get("display_name") or "").strip()
            if action and display_name and display_name != action:
                parts.append(f"{action} ({display_name})")
            elif action:
                parts.append(action)
            elif display_name:
                parts.append(display_name)
            else:
                parts.append(json.dumps(item, sort_keys=True))
        else:
            parts.append(str(item))
    return f"agy produced no output due to denied action(s): {', '.join(parts)}"


class AgyAdapter(CliAdapter):
    """Adapter for Antigravity CLI (`agy --mode plan --sandbox --settings ... --output-format json -p=<prompt>`)."""

    name = "agy"

    def check_extensions(self, workdir):
        # agy has no per-call switch to ignore installed tools.
        for tool, empty in (("plugin", "No plugins installed."), ("mcp", "No MCP servers configured.")):
            result = subprocess.run([self.binary, tool, "list"], cwd=workdir, capture_output=True,
                                    text=True, timeout=10)
            if result.returncode or (result.stdout + (result.stderr or "")).strip() != empty:
                raise AdapterError(f"Brokered evals require an agy profile without {tool} extensions")

    def prompt_on_stdin(self) -> bool:
        return False

    def build_command(
        self,
        *,
        workdir: str,
        schema: dict[str, Any],
        prompt: str = "",
        schema_file: str | None = None,
        model: str | None = None,
        effort: str | None = None,
        workspace_mode: str = "read-only",
        extra_read_dirs: list[str] | None = None,
    ) -> list[str]:
        cmd = [
            self.binary,
            "--mode",
            "accept-edits" if _writable(workspace_mode) else "plan",
            "--sandbox",
            "--settings",
            json.dumps({"permissions": {
                # Agy 1.5.30 matches literal command prefixes and denies git status with only git *.
                "allow": ["command(git *)", *(f"command(git {op})" for op in LOCAL_GIT)],
                "deny": [f"command({cmd})" for cmd in DENIED_COMMANDS] +
                        [f"command({cmd.rstrip(' *')})" for cmd in DENIED_COMMANDS],
            }}) if workspace_mode == "workspace-write" else AGY_HEADLESS_SETTINGS,
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(schema, separators=(",", ":")),
        ]
        if model:
            cmd.extend(["--model", model])
        if effort:
            cmd.extend(["--effort", effort])
        # With --add-dir Agy can start Git outside the clone. Write prompts include the rules.
        if workspace_mode == "read-only":
            for directory in extra_read_dirs or []:
                cmd.extend(["--add-dir", directory])
        if workspace_mode in BROKER_MODES:
            cmd.append("--disable-slash-commands")
            cmd[cmd.index("--settings") + 1] = json.dumps({
                "permissions": {"deny": ["command(*)", "read_url(*)", "search_web(*)"]}
            })
        cmd.append(f"-p={prompt}")
        return cmd

    @staticmethod
    def _parse_payload(value: Any) -> Any:
        try:
            return _parse_json_payload(value)
        except json.JSONDecodeError:
            if isinstance(value, str):
                cleaned = _strip_json_fences(value)
                if cleaned.startswith(("{", "[")):
                    decoded, _ = json.JSONDecoder().raw_decode(cleaned)
                    return decoded
            raise

    def parse_output(self, stdout: str) -> tuple[Any, dict[str, int], str | None]:
        raw_text = stdout.strip()
        if not raw_text:
            raise ValueError("empty stdout")
        obj = json.loads(raw_text)
        if not isinstance(obj, dict):
            raise ValueError("expected JSON object from agy")

        usage = normalize_usage(obj.get("usage"))
        if obj.get("is_error") or obj.get("error"):
            err_val = obj.get("error") or obj.get("result") or "agy reported error"
            if isinstance(err_val, dict):
                err_msg = str(err_val.get("message") or err_val)
            else:
                err_msg = str(err_val)
            return None, usage, err_msg

        saw_empty_payload = False
        for key in ("structured_output", "result", "response", "text", "output"):
            if key in obj and obj[key] is not None:
                val = obj[key]
                if isinstance(val, str) and not _strip_json_fences(val):
                    saw_empty_payload = True
                    continue
                return self._parse_payload(val), usage, None

        denied_actions = obj.get("denied_actions")
        if isinstance(denied_actions, list) and denied_actions:
            return None, usage, _format_denied_actions_error(denied_actions)

        if saw_empty_payload:
            raise ValueError("empty JSON payload")

        if "type" not in obj and "is_error" not in obj:
            return obj, usage, None
        raise ValueError("agy JSON envelope contained no payload field")


ADAPTER_CLASSES: dict[str, type[CliAdapter]] = {
    "claude": ClaudeAdapter,
    "codex": CodexAdapter,
    "agy": AgyAdapter,
}


def get_adapter(
    harness: str,
    *,
    binary: str | None = None,
    path: str | None = None,
) -> CliAdapter:
    """Resolve and instantiate the adapter for a single harness name."""
    if harness not in ADAPTER_CLASSES:
        supported = ", ".join(SUPPORTED_HARNESSES)
        raise AdapterError(f"unknown harness {harness!r}; supported harnesses: {supported}")

    resolved = binary or shutil.which(harness, path=path)
    if not resolved:
        info = detect_harnesses(path=path)
        avail = info["available"]
        avail_str = ", ".join(avail) if avail else "none"
        raise HarnessNotFoundError(
            f"harness {harness!r} is not installed on PATH (available harnesses: {avail_str})"
        )
    return ADAPTER_CLASSES[harness](resolved)
