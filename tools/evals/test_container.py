"""The subject can request checks but never gets a shell or Docker access."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import trial_dev_exec as dev


class Isolation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.rel = 'local/evals/worktrees/trial'
        self.tree = self.root / self.rel
        self.tree.mkdir(parents=True)

    def test_scope(self):
        (self.tree / "escape").symlink_to(self.root)
        for path in (".", "/tmp", self.rel + "/../trial", self.rel + "/escape", "local/evals/worktrees"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                dev.scope(self.root, path)
        self.assertEqual(self.tree, dev.scope(self.root, self.rel))

    def test_commands(self):
        for cmd in ("bash", "cargo run", "git push", "cargo +other test", "cargo"):
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                dev.command(cmd.split())
        for sub in "test fmt clippy build nextest sqlx check".split():
            self.assertEqual(["cargo", sub], dev.command(["cargo", sub]))
        self.assertEqual(["cargo", "run", "--locked", "-p", "ace-layering", "--"],
                         dev.command(["ace-layering"]))

    def test_unhealthy(self):
        with patch.object(dev, "docker", return_value="") as docker:
            with self.assertRaisesRegex(ValueError, "dev"):
                dev.preflight()
            docker.side_effect = ["abc", json.dumps({"State": {"Running": True, "Health": {"Status": "unhealthy"}}})]
            with self.assertRaisesRegex(ValueError, "dev"):
                dev.preflight()

    def fake_docker(self):
        import os
        executable = self.root / "docker"
        executable.write_text("""#!/bin/bash
set -eu
case "$1" in
    compose) echo dev ;;
    inspect) echo '{"State":{"Running":true},"Mounts":[],"Image":"image"}' ;;
    run) echo "$5" > "$LOG/name"; exit "${LAUNCH_STATUS:-0}" ;;
    rm) echo "$3" > "$LOG/removed" ;;
    exec)
        if [ "$2" = -i ]; then
            if [ -n "${WAIT_SLOT:-}" ]; then
                touch "$LOG/waiting"
            else
                echo ready
            fi
            read -t 15 || [ "$?" = 1 ]
            touch "$LOG/released"
        else
            touch "$LOG/running"
            exec tail -f /dev/null
        fi ;;
    *) exit 2 ;;
esac
""")
        executable.chmod(0o700)
        return patch.dict(os.environ, PATH=f"{self.root}:{os.environ['PATH']}", LOG=str(self.root))

    def test_timeout_cleanup(self):
        with self.fake_docker(), self.assertRaises(subprocess.TimeoutExpired):
            with dev.sandbox(self.root, self.rel) as trial:
                trial.execute(["benchmark"], timeout=0.1)
        self.assertTrue((self.root / "removed").exists())
        self.assertEqual((self.root / "name").read_text(), (self.root / "removed").read_text())
        self.assertTrue((self.root / "released").exists())

    def test_active_abort(self):
        import os
        from unittest.mock import Mock, PropertyMock
        registry = Mock()
        for stage in ("waiting", "running"):
            with self.subTest(stage=stage), self.fake_docker(), patch.dict(
                os.environ, WAIT_SLOT="1" if stage == "waiting" else ""
            ):
                type(registry).aborted = PropertyMock(side_effect=(self.root / stage).exists)
                with self.assertRaises(InterruptedError):
                    with dev.sandbox(self.root, self.rel, registry) as trial:
                        trial.execute(["benchmark"], timeout=10)
                self.assertTrue((self.root / "released").exists())
                (self.root / "released").unlink()
                self.assertEqual(stage == "running", (self.root / "name").exists())
                if stage == "running":
                    self.assertEqual((self.root / "name").read_text(), (self.root / "removed").read_text())

    def test_launch_failure_cleanup(self):
        import os
        with self.fake_docker(), patch.dict(os.environ, LAUNCH_STATUS="1"):
            with self.assertRaisesRegex(ValueError, "Docker run failed"):
                with dev.sandbox(self.root, self.rel):
                    self.fail("Container did not start")
        self.assertTrue((self.root / "released").exists())

    def test_mounts(self):
        config = {"Image": "sha256:test", "Mounts": [
            {"Destination": "/workspace", "Source": "host"},
            {"Destination": "/usr/local/cargo/registry", "Name": "registry", "Type": "volume"},
        ]}
        args = dev.launch(config, "trial", self.tree)
        for flag in ("--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges"):
            self.assertIn(flag, args)
        self.assertIn("type=volume,src=registry,dst=/usr/local/cargo/registry,readonly", args)
        self.assertIn(f"type=bind,src={self.tree},dst=/trial,readonly", args)
        self.assertNotIn("host", " ".join(args))
        self.assertIn("/workspace/tools/dev-build-slot", dev.reserve("abc"))
        config["Config"] = {"Env": ["ACE_RS_TARGET_CAP_GB=2"]}
        args = dev.launch(config, "trial", self.tree)
        self.assertIn("/tmp:exec,nosuid,nodev,size=2147483648", args)
        self.assertIn("--memory-swap=12884901888", args)

    def test_adapters_use_broker(self):
        import adapters
        for mode in ("container-dev", "serve-ai-tool"):
            for name in adapters.SUPPORTED_HARNESSES:
                self.check_broker(adapters, mode, name)

    def check_broker(self, adapters, mode, name):
        adapter = adapters.get_adapter(name, binary=name)
        try:
            cmd = adapter.build_command(workdir=str(self.tree), schema={}, schema_file="s",
                                        workspace_mode=mode)
        except adapters.AdapterError as exc:
            self.fail(str(exc))
        self.assertNotIn("--add-dir", cmd)
        if name == "claude":
            self.assertEqual("", cmd[cmd.index("--tools")+1])
            self.assertIn("--strict-mcp-config", cmd)
        elif name == "codex":
            self.assertIn("features.shell_tool=false", cmd)
            self.assertIn("read-only", cmd)
            self.assertIn('web_search="disabled"', cmd)
        else:
            self.assertEqual(["command(*)", "read_url(*)", "search_web(*)"],
                             json.loads(cmd[cmd.index("--settings")+1])["permissions"]["deny"])

    def test_metrics(self):
        import grader
        messages = '\n'.join(json.dumps({"reason": "compiler-artifact", "target": {"name": name},
                                         "executable": "/tmp/target/release/" + name}) for name in ("other", "count"))
        self.assertEqual("/tmp/target/release/count", grader.executable(messages, "count"))
        with self.assertRaises(ValueError):
            grader.executable(messages, "absent")
        self.assertEqual(1234, grader.peak_rss("\tMaximum resident set size (kbytes): 1234\n"))
        with self.assertRaises(ValueError):
            grader.peak_rss("not measured")

    def test_benchmark(self):
        from unittest.mock import Mock
        import grader
        trial = Mock()
        trial.run.return_value = json.dumps({"reason": "compiler-artifact", "target": {"name": "count"},
                                              "executable": "/tmp/target/release/count"})
        trial.execute.side_effect = [json.dumps([ms, f"Maximum resident set size (kbytes): {rss}", 99])
                                     for ms, rss in [(50, 100), (1, 7), (2, 3), (9, 4)]]
        metrics, samples = grader.benchmark(trial, dict(package="p", target="count", args=[], runs=3))
        self.assertEqual(dict(runtime_median_ms=2, peak_rss_kb=4, binary_size_bytes=99), metrics)
        self.assertEqual([[1, 7], [2, 3], [9, 4]], samples)

    def test_grade(self):
        import grader
        from unittest.mock import Mock
        def git(*args):
            subprocess.run(["git", *args], cwd=self.tree, check=True, capture_output=True, timeout=10)
        git("init")
        git("-c", "user.name=Eval", "-c", "user.email=test@example.org", "commit", "--allow-empty", "-m", "base")
        target = "crates/demo/lib.rs"
        (self.tree / target).parent.mkdir(parents=True)
        (self.tree / target).write_text("fn f() {}")
        config = dict(kind="ticket_replay", target_crates=["demo"], allowed_paths=["crates/demo/"],
                      expected={"door": "two-way"}, _dir=str(self.root))
        result = dict(summary="Count matches.", changed_files=[target], door="two-way")
        trial = Mock()
        def grade():
            return grader.grade_ticket_replay_case(config, result, self.tree, trial)
        self.assertTrue(grade()["passed"])
        config["benchmark"] = dict(target="count", package="p", args=[], runs=1, max_runtime_ms=1)
        trial.run.return_value = json.dumps({"reason": "compiler-artifact", "target": {"name": "count"},
                                             "executable": "/tmp/target/release/count"})
        trial.execute.return_value = json.dumps([2, "Maximum resident set size (kbytes): 12", 99])
        self.assertFalse(grade()["checks"]["max_runtime_ms"])
        del config["benchmark"]
        self.assertIn(["ace-wall-clock", target], [c.args[0] for c in trial.run.call_args_list])
        trial.run.side_effect = lambda args: self.fail_clippy(args)
        self.assertFalse(grade()["checks"]["build"])
        trial.run.side_effect = None
        config["oracle_test_patch"] = "test.patch"
        old = '<testcase classname="demo" name="existing"/>'
        new = '<testcase classname="demo" name="hidden"/>'
        def report(uid, cases):
            return f'<testsuites uuid="{uid}"><testsuite>{cases}</testsuite></testsuites>'
        (self.root / "test.patch").write_text(
            "diff --git a/test.rs b/test.rs\nnew file mode 100644\n--- /dev/null\n+++ b/test.rs\n@@ -0,0 +1 @@\n+fn t() {}\n")
        for uid, after, passed in [
            ("after", old, False),
            ("after", old + new, True),
            ("before", new, False),
            ("after", new.replace("/>", "><skipped/></testcase>"), False),
        ]:
            with self.subTest(uid=uid, after=after):
                trial.execute.side_effect = [report("before", old), report(uid, after)]
                self.assertEqual(passed, grade()["checks"]["oracle"])
                (self.tree / "test.rs").unlink()
        trial.execute.side_effect = None
        trial.execute.return_value = report("before", old)
        config["oracle_test_filter"] = "test(t)"
        trial.run.side_effect = lambda args: self.fail_clippy(args, "test(t)")
        self.assertFalse(grade()["checks"]["oracle"])
        (self.tree / "test.rs").unlink()
        trial.run.side_effect = None
        del config["oracle_test_patch"]
        config.update(kind="module_port", crate_name="demo")
        self.assertTrue(grader.grade_module_port_case(config, result, self.tree, trial)["passed"])
        self.assertIn(["ace-layering"], [c.args[0] for c in trial.run.call_args_list])
        diff = "crates/demo/differences.md"
        (self.tree / diff).write_text("| Dumps | Path | Why |\n|---|---|---|\n| * | / | omitted |\n")
        result["changed_files"].append(diff)
        self.assertFalse(grader.grade_module_port_case(config, result, self.tree, trial)["checks"]["differences"])
        (self.tree / ".agents").mkdir()
        (self.tree / ".agents/evil").touch()
        self.assertFalse(grade()["checks"]["paths"])

    @staticmethod
    def fail_clippy(args, failure="clippy"):
        if failure in args:
            raise ValueError("failed check")

    def test_output_limit(self):
        import sys
        with patch.object(dev, "OUTPUT_LIMIT", 10):
            with self.assertRaisesRegex(ValueError, "output"):
                dev.bounded([sys.executable, "-c", "print('x' * 100)"], 10)

    def test_scoreboard(self):
        import scoreboard
        rows = [dict(kind="ticket_replay", status="ok", case_id="trial", trial=i,
                     grade={"checks": {"build": True, "oracle": True}},
                     metrics={"peak_rss_kb": 10 * i, "runtime_median_ms": i, "binary_size_bytes": 100})
                for i in [1, 3]]
        group = scoreboard.compute_aggregate(rows)["by_kind"]["ticket_replay"]
        self.assertEqual(1, group.get("build_pass_rate"))
        self.assertEqual(1, group.get("oracle_pass_rate"))
        self.assertEqual(20, group["metrics"]["peak_rss_kb"])

    def test_dev_poll_skips_generated_files_and_idle_worktrees(self):
        # Run one pass with a disposable state directory and log the paths sent to touch.
        import os
        poll = (dev.ROOT / "docker/dev/poll-host-changes").read_text()
        script = """
touch() {
    if [ "$1" = "-r" ]; then
        echo "$2"
    else
        command touch "$@"
        command touch -t 200001010000 "$@"
    fi
}
sleep() { exit 0; }
""" + poll.replace("/tmp/poll-host-changes", str(self.root / "target"))
        (self.tree / "untrusted").touch()
        for directory in ("local/ace-review", "coverage/html", ".claude/worktrees/idle/crates"):
            path = self.root / directory
            path.mkdir(parents=True)
            (path / "ignored").touch()
        active = self.root / ".claude/worktrees/active/crates"
        active.mkdir(parents=True)
        (active / "source").touch()
        (active.parent / "local").mkdir()
        (active.parent / "local/output").touch()
        (active.parent / "Cargo.toml").touch()
        other = self.root / ".claude/worktrees/other"
        other.mkdir()
        (other / "source").touch()
        proc = self.root / "target/proc"
        processes = [
            ("bash", self.root / ".claude/worktrees/idle"),
            ("bacon", active),
            ("bacon", active),
            (None, None),  # The process exited before the watcher opened comm.
            ("", None),  # The watcher opened comm but read no bytes.
            ("bacon", None),  # The process exited before the watcher read cwd.
            ("bacon", other),
        ]
        for pid, (name, cwd) in enumerate(processes, 1):
            process = proc / str(pid)
            process.mkdir(parents=True)
            if name is not None:
                (process / "comm").write_text(name + "\n" if name else "")
            if cwd is not None:
                (process / "cwd").symlink_to(cwd)
        script = script.replace("/proc/[0-9]*", f'"{proc}"/[0-9]*')
        (self.root / "source").touch()
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10,
                                env={**os.environ, "ACE_RS_POLL_ROOT": str(self.root)}, check=True)
        expected = [self.root / "source", active / "source", active.parent / "Cargo.toml", other / "source"]
        self.assertCountEqual(list(map(str, expected)), result.stdout.splitlines())

    def test_actions(self):
        import runner
        helper = ["python3", "tools/evals/trial_dev_exec.py", self.rel, "--"]
        for args in (["write", "../escape", "bad"], ["delete", ".git"], ["git", "push"],
                     ["git", "diff", "--output=outside"], ["docker", "ps"], [*helper, "sh"],
                     ["write", "tools/evals/grader.py", "bad"]):
            with self.subTest(args=args), self.assertRaises(ValueError):
                runner._action(args, self.root, self.tree, helper)
        self.assertEqual("OK", runner._action(["write", "lib.rs", "fn x() {}"], self.root, self.tree, helper, ["lib.rs"]))
        self.assertEqual("fn x() {}", runner._action(["read", "lib.rs"], self.root, self.tree, helper))

    def test_edit_limits(self):
        import runner
        helper = ["python3", "tools/evals/trial_dev_exec.py", self.rel, "--"]
        for path, allowed in [("Cargo.toml", ["src/lib.rs"]), ("tools/evals/a", ["tools/"]),
                              (".agents/a", [".agents/b"])]:
            file = self.tree / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("original")
            for args in (["write", path, "new"], ["delete", path]):
                with self.subTest(args=args):
                    with self.assertRaises(ValueError):
                        runner._action(args, self.root, self.tree, helper, allowed)
                    self.assertEqual("original", file.read_text())
            runner._action(["delete", path], self.root, self.tree, helper, [path])
            self.assertFalse(file.exists())

    def test_agy_extensions(self):
        import adapters
        adapter = adapters.get_adapter("agy", binary="agy")
        with patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0, "Some plugin")):
            with self.assertRaises(adapters.AdapterError):
                adapter.check_extensions(self.root)
