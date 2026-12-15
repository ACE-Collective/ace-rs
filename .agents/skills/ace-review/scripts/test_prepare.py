#!/usr/bin/env python3
"""Unit tests for prepare.py's build lock, rebase-preserving delta, delta test scope, and verified checks cache."""

import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import prepare


def git(cwd: str, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    res = subprocess.run(["git", "-C", cwd, *args], env=env, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fp:
        return __import__("json").load(fp)


def write(root: str, rel: str, text: str) -> None:
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(text)


class BuildLockScriptTests(unittest.TestCase):
    def test_strip_exec_lock_removes_trailing_flock(self) -> None:
        raw = "docker compose -f /a/compose.yaml exec -T -e CI=true dev flock -w 1800 /workspace/target/.ace-build.lock"
        self.assertEqual(
            prepare.strip_exec_lock(raw),
            "docker compose -f /a/compose.yaml exec -T -e CI=true dev",
        )
        plain = "docker compose exec -T -e CI=true dev"
        self.assertEqual(prepare.strip_exec_lock(plain), plain)
        slotted = "docker compose -f /a/compose.yaml exec -T -e CI=true dev sh /workspace/tools/dev-build-slot"
        self.assertEqual(
            prepare.strip_exec_lock(slotted),
            "docker compose -f /a/compose.yaml exec -T -e CI=true dev",
        )

    def test_checks_script_uses_dev_build_slot_when_repo_has_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "tools"))
            with open(os.path.join(tmp, "tools", "dev-build-slot"), "w", encoding="utf-8") as fp:
                fp.write("#!/bin/sh\n")
            packages = {
                "ace-gui": {"name": "ace-gui", "dir": "crates/ace-gui", "lib": True, "deps": set()},
                "ace-wall-clock": {"name": "ace-wall-clock", "dir": "crates/ace-wall-clock", "lib": False, "deps": set()},
            }
            scope = {"workspace": False, "packages": ["ace-gui"], "changed": ["ace-gui"], "outside": [], "reason": "test"}
            exec_prefix = "docker compose -f /a/compose.yaml exec -T -e CI=true dev sh /workspace/tools/dev-build-slot"
            script = prepare.checks_script(
                tmp, "/tmp/out", 1, exec_prefix, scope, packages,
                sql=False, manifests=False, coverage=False, rust_files=["crates/ace-gui/src/lib.rs"],
            )
            self.assertIn("dev sh /workspace/tools/dev-build-slot sh -s", script)
            self.assertIn("exit[build-lock]=124", script)

    def test_checks_script_runs_steps_under_single_bounded_flock(self) -> None:
        packages = {
            "ace-gui": {"name": "ace-gui", "dir": "crates/ace-gui", "lib": True, "deps": set()},
            "ace-wall-clock": {"name": "ace-wall-clock", "dir": "crates/ace-wall-clock", "lib": False, "deps": set()},
        }
        scope = {"workspace": False, "packages": ["ace-gui"], "changed": ["ace-gui"], "outside": [], "reason": "test"}
        exec_prefix = "docker compose -f /a/compose.yaml exec -T -e CI=true dev flock -w 1800 /workspace/target/.ace-build.lock"
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "Cargo.toml"), "w", encoding="utf-8") as fp:
                fp.write("[workspace]\n")
            script = prepare.checks_script(
                tmp, "/tmp/out", 1, exec_prefix, scope, packages,
                sql=False, manifests=False, coverage=False, rust_files=["crates/ace-gui/src/lib.rs"],
            )
        # Single docker compose exec wrapping all build/test steps under one flock
        self.assertIn("flock -w", script)
        self.assertIn(".ace-build.lock", script)
        self.assertIn("exit[build-lock]=124", script)
        self.assertEqual(script.count("docker compose -f /a/compose.yaml exec -T -e CI=true dev sh -s"), 1)
        self.assertIn("cargo clippy --locked --all-targets -p ace-gui -- -D warnings", script)
        self.assertIn("cargo nextest run --locked --no-fail-fast -p ace-gui", script)
        self.assertIn("cargo test --doc --locked -p ace-gui", script)

    def test_checks_script_runs_the_site_checks_when_the_repo_has_no_cargo_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".factory"))
            with open(os.path.join(tmp, ".factory", "config.toml"), "w", encoding="utf-8") as fp:
                fp.write(
                    '[[check]]\nname = "fmt"\ncommand = "terraform fmt -check -recursive"\n\n'
                    '[[check]]\nname = "validate"\ncommand = "bin/validate {changed}"\npaths = ["*.tf", "*/*.tf"]\n\n'
                    '[[check]]\nname = "lint"\ncommand = "lint {changed}"\npaths = ["*.py"]\n'
                )
            exec_prefix = "docker compose -f /a/compose.yaml exec -T -e CI=true dev flock -w 1800 /workspace/target/.ace-build.lock"
            scope = {"workspace": False, "packages": [], "changed": [], "outside": [], "reason": "test"}
            script = prepare.checks_script(
                tmp, "/tmp/out", 1, exec_prefix, scope, {},
                sql=False, manifests=False, coverage=False, rust_files=[],
                changed_files=["envs/dev/main.tf", "README.md"],
            )
        self.assertNotIn("cargo", script)
        self.assertIn("step fmt sh -c 'terraform fmt -check -recursive'", script)
        self.assertIn("step validate sh -c 'bin/validate envs/dev/main.tf'", script)
        self.assertIn("== lint: skipped, it changes none of *.py", script)
        self.assertNotIn("exit[lint]", script)

    def test_checks_script_fails_when_a_repo_without_cargo_has_no_site_checks(self) -> None:
        exec_prefix = "docker compose exec -T -e CI=true dev"
        scope = {"workspace": False, "packages": [], "changed": [], "outside": [], "reason": "test"}
        with tempfile.TemporaryDirectory() as tmp:
            script = prepare.checks_script(
                tmp, "/tmp/out", 1, exec_prefix, scope, {},
                sql=False, manifests=False, coverage=False, rust_files=[], changed_files=["main.tf"],
            )
        self.assertNotIn("cargo", script)
        self.assertIn("exit[checks]=2", script)
        self.assertFalse(prepare.checks_text_passed(
            "== checks: none\nexit[checks]=2: no Cargo.toml and no [[check]] in .factory/config.toml\n== done\n"))

    def _site_script(self, config: str, changed: list[str], deleted: list[str] | None = None) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".factory"))
            with open(os.path.join(tmp, ".factory", "config.toml"), "w", encoding="utf-8") as fp:
                fp.write(config)
            scope = {"workspace": False, "packages": [], "changed": [], "outside": [], "reason": "test"}
            return prepare.checks_script(
                tmp, "/tmp/out", 1, "docker compose exec -T -e CI=true dev", scope, {},
                sql=False, manifests=False, coverage=False, rust_files=[],
                changed_files=changed, deleted_files=deleted or [],
            )

    def _run_inner(self, script: str) -> str:
        """The script's container steps, run by a local sh in place of the dev container."""
        inner = script.split("<<'ACE_CHECKS_EOF'\n", 1)[1].split("ACE_CHECKS_EOF\n", 1)[0]
        # the build lock is the dev container's; a host with flock would otherwise try /workspace/target
        env = {**os.environ, "ACE_RS_BUILD_SLOT_LOCKED": "1"}
        result = subprocess.run(["sh", "-s"], input=inner + "echo '== done'\n", capture_output=True, text=True, env=env)
        self.assertEqual(result.stderr, "", result.stderr)
        return result.stdout

    def test_site_checks_pass_when_every_check_is_skipped(self) -> None:
        script = self._site_script('[[check]]\nname = "validate"\ncommand = "false {changed}"\npaths = ["*.tf"]\n',
                                   ["README.md"])
        output = self._run_inner(script)
        self.assertIn("== validate: skipped", output)
        self.assertIn("exit[checks]=0", output)
        self.assertTrue(prepare.checks_text_passed(output))

    def test_site_checks_fail_when_the_config_does_not_parse(self) -> None:
        script = self._site_script("bad = [\n", ["main.tf"])
        self.assertNotIn("cargo", script)
        output = self._run_inner(script)
        self.assertIn("exit[checks]=2", output)
        self.assertIn("does not parse", output)
        self.assertFalse(prepare.checks_text_passed(output))

    def test_a_site_check_that_asks_for_deleted_files_runs_when_a_change_only_deletes(self) -> None:
        config = ('[[check]]\nname = "fmt"\ncommand = "fmt {changed}"\npaths = ["*.tf"]\n\n'
                  '[[check]]\nname = "validate"\ncommand = "validate {changed} {deleted}"\npaths = ["*.tf"]\n')
        script = self._site_script(config, ["README.md"], deleted=["modules/a/outputs.tf"])
        self.assertIn("== fmt: skipped", script)
        self.assertIn("step validate sh -c 'validate  modules/a/outputs.tf'", script)

    def test_check_commands_fill_in_the_changed_files_a_check_matches(self) -> None:
        planned = prepare.check_commands(
            [{"name": "v", "command": "v {changed}", "paths": ["*.tf"]}, {"name": "all", "command": "a {changed}"}],
            ["a.tf", "b c.md"],
        )
        self.assertEqual(planned, [{"name": "v", "command": "v a.tf"}, {"name": "all", "command": "a a.tf 'b c.md'"}])


class RebaseDeltaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-b", "main")
        write(self.repo, "src/a.rs", "fn a() {}\n\n\n\nfn z() {}\n")
        write(self.repo, "src/b.rs", "fn b() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "init")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_delta_preserved_across_clean_rebase(self) -> None:
        base1 = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-b", "feat")
        write(self.repo, "src/a.rs", "fn a() { 1 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "round 1")
        tree1 = git(self.repo, "rev-parse", "HEAD^{tree}")

        # Main advances on an unrelated file
        git(self.repo, "checkout", "main")
        write(self.repo, "src/b.rs", "fn b() { 99 }\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "main unrelated")
        base2 = git(self.repo, "rev-parse", "HEAD")

        # Feature rebases cleanly and adds a fix
        git(self.repo, "checkout", "feat")
        git(self.repo, "rebase", "main")
        write(self.repo, "src/a.rs", "fn a() { 2 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "round 2 fix")
        tree2 = git(self.repo, "rev-parse", "HEAD^{tree}")

        res = prepare.compute_delta(
            self.repo,
            {"merge_base": base1, "tree": tree1},
            merge_base=base2,
            tree=tree2,
            changed_paths={"src/a.rs"},
            force_full=False,
        )
        self.assertTrue(res["delta"])
        self.assertTrue(res["rebased"])
        self.assertFalse(res["unchanged"])
        self.assertEqual(res["rebased_overlap"], [])
        self.assertIn("fn a() { 2 }", res["delta_diff"])
        self.assertNotIn("src/b.rs", res["delta_diff"])
        self.assertEqual([c[2] for c in res["delta_changed"]], ["src/a.rs"])

    def test_delta_preserved_per_file_on_conflicting_rebase(self) -> None:
        write(self.repo, "src/c.rs", "fn c() {}\n")
        write(self.repo, "src/d.rs", "fn d() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "add c and d")
        base1 = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "checkout", "-b", "feat")
        write(self.repo, "src/a.rs", "fn a() { 1 }\n\n\n\nfn z() {}\n")
        write(self.repo, "src/c.rs", "fn c() { 1 }\n")
        write(self.repo, "src/d.rs", "fn d() { 1 }\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "round 1")
        tree1 = git(self.repo, "rev-parse", "HEAD^{tree}")

        # Main edits the exact same line in src/a.rs -> real conflict, plus unrelated src/b.rs
        git(self.repo, "checkout", "main")
        write(self.repo, "src/a.rs", "fn a() { 99 }\n\n\n\nfn z() {}\n")
        write(self.repo, "src/b.rs", "fn b() { 99 }\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "main conflict")
        base2 = git(self.repo, "rev-parse", "HEAD")

        # Rebased branch resolves src/a.rs, edits src/d.rs for fallout, leaves src/c.rs untouched
        git(self.repo, "checkout", "feat")
        git(self.repo, "reset", "--hard", base2)
        write(self.repo, "src/a.rs", "fn a() { 100 }\n\n\n\nfn z() {}\n")
        write(self.repo, "src/c.rs", "fn c() { 1 }\n")
        write(self.repo, "src/d.rs", "fn d() { 2 }\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "rebased resolved")
        tree2 = git(self.repo, "rev-parse", "HEAD^{tree}")

        res = prepare.compute_delta(
            self.repo,
            {"merge_base": base1, "tree": tree1},
            merge_base=base2,
            tree=tree2,
            changed_paths={"src/a.rs", "src/c.rs", "src/d.rs"},
            force_full=False,
        )
        self.assertTrue(res["delta"])
        self.assertTrue(res["rebased"])
        self.assertFalse(res["unchanged"])
        self.assertEqual(res["rebased_conflicts"], ["src/a.rs"])
        self.assertEqual(res["rebased_overlap"], ["src/a.rs"])
        self.assertEqual(sorted(c[2] for c in res["delta_changed"]), ["src/a.rs", "src/d.rs"])
        self.assertIn("fn a() { 100 }", res["delta_diff"])
        self.assertIn("fn d() { 2 }", res["delta_diff"])
        self.assertNotIn("<<<<<<<", res["delta_diff"])
        # Untouched PR file src/c.rs and main-only src/b.rs stay out of the delta
        self.assertNotIn("src/c.rs", res["delta_diff"])
        self.assertNotIn("src/b.rs", res["delta_diff"])

    def test_delta_falls_back_to_full_when_merge_tree_errors(self) -> None:
        base1 = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-b", "feat")
        write(self.repo, "src/a.rs", "fn a() { 1 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "round 1")
        tree1 = git(self.repo, "rev-parse", "HEAD^{tree}")

        git(self.repo, "checkout", "main")
        write(self.repo, "src/b.rs", "fn b() { 99 }\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "main move")
        base2 = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "checkout", "feat")
        git(self.repo, "rebase", "main")
        tree2 = git(self.repo, "rev-parse", "HEAD^{tree}")

        fake = subprocess.CompletedProcess(["git"], returncode=128, stdout="", stderr="fatal")
        with unittest.mock.patch.object(prepare.subprocess, "run", side_effect=[
            subprocess.CompletedProcess(["git"], 0, "", ""),  # cat-file tree
            subprocess.CompletedProcess(["git"], 0, "", ""),  # cat-file base
            fake,                                             # merge-tree error
        ]):
            res = prepare.compute_delta(
                self.repo,
                {"merge_base": base1, "tree": tree1},
                merge_base=base2,
                tree=tree2,
                changed_paths={"src/a.rs"},
                force_full=False,
            )
        self.assertFalse(res["delta"])
        self.assertIn("conflict", (res["delta_reason"] or "").lower())

    def test_delta_rebase_records_non_conflicting_file_overlap(self) -> None:
        base1 = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-b", "feat")
        write(self.repo, "src/a.rs", "fn a() { 1 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "round 1")
        tree1 = git(self.repo, "rev-parse", "HEAD^{tree}")

        # Main edits the bottom of src/a.rs (clean merge, same file)
        git(self.repo, "checkout", "main")
        write(self.repo, "src/a.rs", "fn a() {}\n\n\n\nfn z() { 9 }\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "main bottom")
        base2 = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "checkout", "feat")
        git(self.repo, "rebase", "main")
        tree2 = git(self.repo, "rev-parse", "HEAD^{tree}")

        res = prepare.compute_delta(
            self.repo,
            {"merge_base": base1, "tree": tree1},
            merge_base=base2,
            tree=tree2,
            changed_paths={"src/a.rs"},
            force_full=False,
        )
        self.assertTrue(res["delta"])
        self.assertTrue(res["rebased"])
        self.assertTrue(res["unchanged"])
        self.assertEqual(res["rebased_overlap"], ["src/a.rs"])


class DeltaScopeAndCacheTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.packages = {
            "ace-results": {"name": "ace-results", "dir": "crates/ace-results", "lib": True, "deps": set()},
            "ace-core": {"name": "ace-core", "dir": "crates/ace-core", "lib": True, "deps": {"ace-results"}},
            "ace-mod-rdap": {"name": "ace-mod-rdap", "dir": "crates/ace-mod-rdap", "lib": True, "deps": {"ace-results"}},
            "ace-app": {"name": "ace-app", "dir": "crates/ace-app", "lib": True, "deps": {"ace-core", "ace-mod-rdap"}},
        }

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_checks(self, directory: str, ok: bool) -> None:
        os.makedirs(directory, exist_ok=True)
        exit_code = 0 if ok else 100
        with open(os.path.join(directory, "checks.txt"), "w") as fp:
            fp.write(f"== clippy: ...\nexit[clippy]=0\n== nextest: ...\nexit[nextest]={exit_code}\n== done\n")

    def test_delta_round_narrows_scope_when_prev_full_checks_passed(self) -> None:
        prev_dir = os.path.join(self.tmp.name, "round-1")
        self.write_checks(prev_dir, ok=True)
        full_changed = [("M", "crates/ace-results/src/lib.rs", "crates/ace-results/src/lib.rs"),
                        ("M", "crates/ace-mod-rdap/src/lib.rs", "crates/ace-mod-rdap/src/lib.rs")]
        delta_changed = [("M", "crates/ace-mod-rdap/src/lib.rs", "crates/ace-mod-rdap/src/lib.rs")]
        full_scope = prepare.test_scope(full_changed, self.packages)
        self.assertTrue(full_scope["workspace"])

        scope, kind, full_base = prepare.select_checks_scope(
            full_scope=full_scope,
            packages=self.packages,
            delta=True,
            rebased=False,
            delta_changed=delta_changed,
            merge_base="base111",
            previous_dir=prev_dir,
            previous_target={"merge_base": "base111", "full_checks_base": "base111"},
        )
        self.assertEqual(kind, "delta")
        self.assertEqual(full_base, "base111")
        self.assertFalse(scope["workspace"])
        self.assertEqual(scope["packages"], ["ace-app", "ace-mod-rdap"])

    def test_delta_round_keeps_full_scope_if_prev_checks_failed_or_rebased(self) -> None:
        prev_dir = os.path.join(self.tmp.name, "round-1")
        self.write_checks(prev_dir, ok=False)
        full_changed = [("M", "crates/ace-results/src/lib.rs", "crates/ace-results/src/lib.rs")]
        delta_changed = [("M", "crates/ace-mod-rdap/src/lib.rs", "crates/ace-mod-rdap/src/lib.rs")]
        full_scope = prepare.test_scope(full_changed, self.packages)

        scope_fail, kind_fail, _ = prepare.select_checks_scope(
            full_scope=full_scope,
            packages=self.packages,
            delta=True,
            rebased=False,
            delta_changed=delta_changed,
            merge_base="base111",
            previous_dir=prev_dir,
            previous_target={"merge_base": "base111", "full_checks_base": "base111"},
        )
        self.assertEqual(kind_fail, "full")
        self.assertTrue(scope_fail["workspace"])

        # Now pass round 1, but rebase onto base222 -> still full scope!
        self.write_checks(prev_dir, ok=True)
        scope_reb, kind_reb, full_base = prepare.select_checks_scope(
            full_scope=full_scope,
            packages=self.packages,
            delta=True,
            rebased=True,
            delta_changed=delta_changed,
            merge_base="base222",
            previous_dir=prev_dir,
            previous_target={"merge_base": "base111", "full_checks_base": "base111"},
        )
        self.assertEqual(kind_reb, "full")
        self.assertEqual(full_base, "base222")
        self.assertTrue(scope_reb["workspace"])

    def test_verified_checks_cache_roundtrip_and_invalidation(self) -> None:
        state_dir = os.path.join(self.tmp.name, "state")
        full_scope = {"workspace": False, "packages": ["ace-app", "ace-gui"], "changed": ["ace-gui"], "outside": [], "reason": ""}
        delta_scope = {"workspace": False, "packages": ["ace-gui"], "changed": ["ace-gui"], "outside": [], "reason": ""}
        ok_txt = "== fmt: ...\nexit[fmt]=0\n== nextest: ...\nexit[nextest]=0\n== done\n"
        bad_txt = "== fmt: ...\nexit[fmt]=0\n== nextest: ...\nexit[nextest]=100\n== done\n"

        # Failed checks must not be cached
        saved_bad = prepare.save_verified_checks(
            state_dir, tree="treeAAA", merge_base="base111", kind="ace-rs",
            scope=full_scope, sql=False, manifests=False, rust_files=["crates/ace-gui/src/lib.rs"],
            checks_text=bad_txt,
        )
        self.assertIsNone(saved_bad)

        # Passing checks are cached and reused for exact match
        saved = prepare.save_verified_checks(
            state_dir, tree="treeAAA", merge_base="base111", kind="ace-rs",
            scope=full_scope, sql=False, manifests=False, rust_files=["crates/ace-gui/src/lib.rs"],
            checks_text=ok_txt,
        )
        self.assertIsNotNone(saved)

        hit = prepare.lookup_verified_checks(
            state_dir, tree="treeAAA", merge_base="base111", kind="ace-rs",
            scopes=[delta_scope, full_scope], sql=False, manifests=False, rust_files=["crates/ace-gui/src/lib.rs"],
        )
        self.assertIsNotNone(hit)
        self.assertIn("exit[nextest]=0", hit["checks_text"])

        # Edited tree invalidates cache
        miss_tree = prepare.lookup_verified_checks(
            state_dir, tree="treeBBB", merge_base="base111", kind="ace-rs",
            scopes=[full_scope], sql=False, manifests=False, rust_files=["crates/ace-gui/src/lib.rs"],
        )
        self.assertIsNone(miss_tree)

        # Moved merge_base invalidates cache
        miss_base = prepare.lookup_verified_checks(
            state_dir, tree="treeAAA", merge_base="base222", kind="ace-rs",
            scopes=[full_scope], sql=False, manifests=False, rust_files=["crates/ace-gui/src/lib.rs"],
        )
        self.assertIsNone(miss_base)

    def test_verify_cli_caches_and_prepare_reuses_for_identical_tree(self) -> None:
        repo = os.path.realpath(os.path.join(self.tmp.name, "repo"))
        state_dir = os.path.join(self.tmp.name, "state")
        fake_exec = os.path.join(self.tmp.name, "fake-exec")
        os.makedirs(repo)
        git(repo, "init", "-b", "main")
        write(repo, "README.md", "hello\n")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "init")
        git(repo, "checkout", "-b", "feat")
        write(repo, "README.md", "hello world\n")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "update readme")

        # Tiny stub mimicking `docker compose exec` so checks.sh runs fast with exit 0 on every step
        with open(fake_exec, "w", encoding="utf-8") as fp:
            fp.write("#!/bin/sh\nif [ \"$1\" = \"true\" ]; then exit 0; fi\n"
                     "echo '== fmt: ok'\necho 'exit[fmt]=0'\n")
        os.chmod(fake_exec, 0o755)

        prepare_py = os.path.join(HERE, "prepare.py")
        v_res = subprocess.run(
            [sys.executable, prepare_py, "--verify", "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        v_json = __import__("json").loads(v_res.stdout)
        self.assertTrue(v_json["ok"])
        self.assertFalse(v_json["cached"])

        # Second --verify hits cache immediately
        v_res2 = subprocess.run(
            [sys.executable, prepare_py, "--verify", "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        v_json2 = __import__("json").loads(v_res2.stdout)
        self.assertTrue(v_json2["ok"])
        self.assertTrue(v_json2["cached"])

        # Now run prepare.py for review round 1 -> must reuse verified checks!
        p_res = subprocess.run(
            [sys.executable, prepare_py, "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        p_json = __import__("json").loads(p_res.stdout)
        self.assertTrue(p_json["checks_reused"])
        checks_txt = os.path.join(p_json["bundle"], "checks.txt")
        self.assertTrue(os.path.exists(checks_txt))
        with open(checks_txt) as fp:
            txt = fp.read()
        self.assertIn("reused verified checks", txt)
        self.assertIn("== done", txt)

        # Edit one file -> tree changes -> review round 1 re-prepare must NOT reuse!
        write(repo, "README.md", "changed again\n")
        p_res2 = subprocess.run(
            [sys.executable, prepare_py, "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        p_json2 = __import__("json").loads(p_res2.stdout)
        self.assertFalse(p_json2["checks_reused"])
        self.assertFalse(os.path.exists(os.path.join(p_json2["bundle"], "checks.txt")))


    def test_a_repo_without_cargo_checks_deleted_files_and_the_whole_change_every_round(self) -> None:
        repo = os.path.realpath(os.path.join(self.tmp.name, "tfrepo"))
        state_dir = os.path.join(self.tmp.name, "tfstate")
        fake_exec = os.path.join(self.tmp.name, "tf-fake-exec")
        os.makedirs(repo)
        git(repo, "init", "-b", "main")
        write(repo, ".factory/config.toml",
              '[[check]]\nname = "v"\ncommand = "v {changed} -- {deleted}"\npaths = ["*.tf"]\n')
        for name in ("a.tf", "b.tf", "gone.tf"):
            write(repo, name, f"# {name}\n")
        write(repo, "old.tf", "# a file long enough that git sees its move as a rename\n" * 5)
        git(repo, "add", ".")
        git(repo, "commit", "-m", "init")
        git(repo, "checkout", "-b", "feat")
        write(repo, "a.tf", "# a.tf changed\n")
        git(repo, "rm", "-q", "gone.tf")
        git(repo, "mv", "old.tf", "new.tf")
        git(repo, "commit", "-m", "change a, delete gone, rename old")
        with open(fake_exec, "w", encoding="utf-8") as fp:
            fp.write("#!/bin/sh\nif [ \"$1\" = \"true\" ]; then exit 0; fi\necho 'exit[v]=0'\n")
        os.chmod(fake_exec, 0o755)
        prepare_py = os.path.join(HERE, "prepare.py")

        def round_checks() -> tuple[str, dict]:
            res = subprocess.run(
                [sys.executable, prepare_py, "--repo", repo, "--base", "main",
                 "--exec", fake_exec, "--state-dir", state_dir],
                capture_output=True, text=True, check=True,
            )
            bundle = __import__("json").loads(res.stdout)["bundle"]
            with open(os.path.join(bundle, "checks.sh"), encoding="utf-8") as fp:
                script = fp.read()
            # the round passes and finishes, so the next one is a delta round
            self.write_checks(bundle, ok=True)
            write(bundle, "summary.json", "{}\n")
            return script, load(os.path.join(bundle, "target.json"))

        script, _ = round_checks()
        self.assertIn("step v sh -c 'v a.tf new.tf -- gone.tf old.tf'", script)
        write(repo, "b.tf", "# b.tf changed in a fix round\n")
        git(repo, "commit", "-qam", "fix round touches b only")
        script, target = round_checks()
        self.assertEqual(target.get("checks_scope_kind"), "delta")
        self.assertIn("step v sh -c 'v a.tf b.tf new.tf -- gone.tf old.tf'", script)

        # --verify, which factory.py verify runs before each push, gets the removed files too: a
        # fake exec that keeps the steps it is sent stands in for the dev container
        sent = os.path.join(self.tmp.name, "tf-sent")
        capture_exec = os.path.join(self.tmp.name, "tf-capture-exec")
        with open(capture_exec, "w", encoding="utf-8") as fp:
            fp.write(f"#!/bin/sh\nif [ \"$1\" = \"true\" ]; then exit 0; fi\ncat > {sent}\necho 'exit[v]=0'\n")
        os.chmod(capture_exec, 0o755)
        subprocess.run(
            [sys.executable, prepare_py, "--verify", "--no-cache", "--repo", repo, "--base", "main",
             "--exec", capture_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        with open(sent, encoding="utf-8") as fp:
            self.assertIn("step v sh -c 'v a.tf b.tf new.tf -- gone.tf old.tf'", fp.read())


class CompactResumeAndRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_plan_review_fanout_tiers_by_diff_size_and_skips_irrelevant_perf(self) -> None:
        tiny_diff = "--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1 +1,2 @@\n fn a() {}\n+fn b() {}\n"
        plan = prepare.plan_review_fanout(
            tiny_diff, changed=[("M", "src/a.rs", "src/a.rs")], leads=[], force_full=False,
        )
        self.assertEqual(plan["review_mode"], "compact")
        self.assertEqual(plan["review_diff_lines"], 1)
        self.assertIn("performance", plan["skip_dimensions"])
        self.assertEqual(len(plan["review_groups"]), 1)
        self.assertNotIn("performance", plan["review_groups"][0])

        # Medium diff with SQL keeps performance and splits into 2 groups
        med_lines = ["--- a/src/q.rs", "+++ b/src/q.rs", "@@ -1 +1,80 @@"]
        med_lines.append('+let rows = sqlx::query("SELECT id FROM alerts").fetch_all(pool).await?;')
        med_lines.extend(f"+let x{i} = {i};" for i in range(75))
        plan_med = prepare.plan_review_fanout(
            "\n".join(med_lines) + "\n",
            changed=[("M", "src/q.rs", "src/q.rs"), ("M", "src/b.rs", "src/b.rs")],
            leads=[],
            force_full=False,
        )
        self.assertEqual(plan_med["review_mode"], "compact")
        self.assertEqual(plan_med["skip_dimensions"], [])
        self.assertEqual(len(plan_med["review_groups"]), 2)
        self.assertIn("performance", [d for g in plan_med["review_groups"] for d in g])

        # Large diff or force_full uses standard 1-per-dimension fanout
        big_lines = ["--- a/src/big.rs", "+++ b/src/big.rs"] + [f"+let v{i} = {i};" for i in range(200)]
        plan_big = prepare.plan_review_fanout(
            "\n".join(big_lines) + "\n",
            changed=[("M", "src/big.rs", "src/big.rs")],
            leads=[],
            force_full=False,
        )
        self.assertEqual(plan_big["review_mode"], "standard")
        self.assertTrue(all(len(g) == 1 for g in plan_big["review_groups"]))

        plan_forced = prepare.plan_review_fanout(
            tiny_diff, changed=[("M", "src/a.rs", "src/a.rs")], leads=[], force_full=True,
        )
        self.assertEqual(plan_forced["review_mode"], "standard")
        self.assertEqual(plan_forced["skip_dimensions"], [])
        self.assertEqual(len(plan_forced["review_groups"]), 5)

    def test_resume_preserves_artifacts_and_records_passing_checks(self) -> None:
        repo = os.path.realpath(os.path.join(self.tmp.name, "repo"))
        state_dir = os.path.join(self.tmp.name, "state")
        fake_exec = os.path.join(self.tmp.name, "fake-exec")
        os.makedirs(repo)
        git(repo, "init", "-b", "main")
        write(repo, "README.md", "hello\n")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "init")
        git(repo, "checkout", "-b", "feat")
        write(repo, "README.md", "hello world\n")
        git(repo, "add", ".")
        git(repo, "commit", "-m", "update readme")
        with open(fake_exec, "w", encoding="utf-8") as fp:
            fp.write("#!/bin/sh\nif [ \"$1\" = \"true\" ]; then exit 0; fi\necho '== fmt: ok'\necho 'exit[fmt]=0'\n")
        os.chmod(fake_exec, 0o755)

        prepare_py = os.path.join(HERE, "prepare.py")
        p1 = subprocess.run(
            [sys.executable, prepare_py, "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        t1 = __import__("json").loads(p1.stdout)
        bundle = t1["bundle"]
        self.assertFalse(t1["resumed"])
        self.assertFalse(t1["checks_reused"])

        # Simulate interrupted round: checks.txt passed and uptime findings were written, no summary.json
        with open(os.path.join(bundle, "checks.txt"), "w", encoding="utf-8") as fp:
            fp.write("== fmt: ok\nexit[fmt]=0\n== done\n")
        with open(os.path.join(bundle, "findings-uptime.json"), "w", encoding="utf-8") as fp:
            fp.write("[]\n")

        # --resume on identical tree preserves both and records checks into verified-checks/
        p2 = subprocess.run(
            [sys.executable, prepare_py, "--resume", "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        t2 = __import__("json").loads(p2.stdout)
        self.assertTrue(t2["resumed"])
        self.assertTrue(t2["checks_reused"])
        self.assertEqual(t2["bundle"], bundle)
        self.assertIn("findings-uptime.json", t2["existing_artifacts"])
        self.assertIn("checks.txt", t2["existing_artifacts"])
        self.assertTrue(os.path.exists(os.path.join(bundle, "findings-uptime.json")))

        # A fresh non-resume prepare on the same tree now hits the auto-recorded verified-checks cache!
        p3 = subprocess.run(
            [sys.executable, prepare_py, "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        t3 = __import__("json").loads(p3.stdout)
        self.assertFalse(t3["resumed"])
        self.assertTrue(t3["checks_reused"])
        self.assertFalse(os.path.exists(os.path.join(t3["bundle"], "findings-uptime.json")))

        # Editing the tree invalidates --resume (starts fresh)
        write(repo, "README.md", "edited\n")
        p4 = subprocess.run(
            [sys.executable, prepare_py, "--resume", "--repo", repo, "--base", "main",
             "--exec", fake_exec, "--state-dir", state_dir],
            capture_output=True, text=True, check=True,
        )
        t4 = __import__("json").loads(p4.stdout)
        self.assertFalse(t4["resumed"])
        self.assertFalse(t4["checks_reused"])


class MechanicalChecksTests(unittest.TestCase):
    def scan(self, source: str, kind: str = "lib") -> list[dict]:
        added = set(range(1, len(source.splitlines()) + 1))
        return prepare.scan_rust("crates/ace-core/src/sample.rs", source, added, kind)

    def test_pg_sleep_in_test_flagged_unless_commented(self) -> None:
        src = (
            "#[tokio::test]\n"
            "async fn bad() {\n"
            '    sqlx::query("SELECT pg_sleep(0.7)").execute(pool).await;\n'
            "    // intentional lock-timing probe\n"
            '    sqlx::query("SELECT pg_sleep(0.1)").execute(pool).await;\n'
            "}\n"
        )
        leads = self.scan(src, kind="test")
        checks = [(l["check"], l["line"]) for l in leads]
        self.assertEqual(checks, [("pg-sleep-in-test", 3)])

    def test_all_threads_log_capture_flagged_unless_commented(self) -> None:
        src = (
            "#[tokio::test]\n"
            "async fn logs() {\n"
            "    let cap = ace_testkit::LogCapture::all_threads();\n"
            "    // spawned worker logs on another thread; filtered by unique id\n"
            "    let ok = ace_testkit::LogCapture::all_threads();\n"
            "}\n"
        )
        leads = self.scan(src, kind="test")
        checks = [(l["check"], l["line"]) for l in leads]
        self.assertEqual(checks, [("all-threads-log-capture", 3)])

    def test_unbounded_test_accept_flagged_unless_bounded_or_commented(self) -> None:
        src = (
            "#[tokio::test]\n"
            "async fn stub_server() {\n"
            "    let (stream, _) = listener.accept().await.unwrap();\n"
            "    let bounded = tokio::time::timeout(dur, listener.accept()).await;\n"
            "    // bounded by client drop in test\n"
            "    let (ok, _) = listener.accept().await.unwrap();\n"
            "}\n"
        )
        leads = self.scan(src, kind="test")
        checks = [(l["check"], l["line"]) for l in leads]
        self.assertEqual(checks, [("unbounded-test-accept", 3)])

    def test_bare_error_log_flagged_in_library_code_when_no_structured_fields(self) -> None:
        src = (
            "pub fn run(id: &str, err: &str) {\n"
            '    tracing::error!("failed to process {id}: {err}");\n'
            '    tracing::error!(alert = %id, error = %err, "failed to process");\n'
            '    tracing::error!(%err, "failed");\n'
            "    // span carries root_id and task_id\n"
            '    tracing::error!("outer span has fields");\n'
            "}\n"
        )
        leads = self.scan(src, kind="lib")
        checks = [(l["check"], l["line"]) for l in leads]
        self.assertEqual(checks, [("bare-error-log", 2)])

    def test_doc_skip_excludes_eval_cases_and_fixtures_but_keeps_eval_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            os.makedirs(repo)
            subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.email", "test@example.com"], check=True)
            subprocess.run(["git", "-C", repo, "config", "user.name", "Test"], check=True)

            files = {
                "crates/ace-core/src/db.rs": "pub struct CancelSafeBegin;\n",
                "tools/evals/cases/sample/pr.md": "Mentions `CancelSafeBegin` in crates/ace-core/src/db.rs.\n",
                "tools/evals/fixtures/sample/pr.md": "Mentions `CancelSafeBegin` in crates/ace-core/src/db.rs.\n",
                "tools/evals/README.md": "Instructional doc naming `CancelSafeBegin` in crates/ace-core/src/db.rs.\n",
            }
            for rel, content in files.items():
                full = os.path.join(repo, rel)
                os.makedirs(os.path.dirname(full), exist_ok=True)
                with open(full, "w", encoding="utf-8") as fp:
                    fp.write(content)
            subprocess.run(["git", "-C", repo, "add", "."], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-q", "-m", "init"], check=True)

            related = prepare.related_docs(repo, "HEAD", {"crates/ace-core/src/db.rs"})
            self.assertIn("tools/evals/README.md", related)
            self.assertNotIn("tools/evals/cases/", related)
            self.assertNotIn("tools/evals/fixtures/", related)

            # Remove CancelSafeBegin and verify stale-reference skips frozen eval pr.md files
            # while still flagging tools/evals/README.md.
            with open(os.path.join(repo, "crates/ace-core/src/db.rs"), "w", encoding="utf-8") as fp:
                fp.write("pub struct Other;\n")
            subprocess.run(["git", "-C", repo, "add", "."], check=True)
            subprocess.run(["git", "-C", repo, "commit", "-q", "-m", "remove symbol"], check=True)

            tree = prepare.git(repo, "rev-parse", "HEAD^{tree}").strip()
            merge_base = prepare.git(repo, "rev-parse", "HEAD~1").strip()
            diff = prepare.git(repo, "diff", f"{merge_base}..HEAD")
            changed = [("M", "crates/ace-core/src/db.rs", "crates/ace-core/src/db.rs")]
            head_text = lambda path: prepare.show(repo, tree, path)
            refs = prepare.removed_refs(repo, tree, merge_base, changed, diff, head_text)
            self.assertTrue(refs)
            docs = [
                p for p in prepare.git(repo, "ls-tree", "-r", "--name-only", tree).splitlines()
                if p.endswith(".md") and not p.startswith(prepare.DOC_SKIP)
                and not os.path.basename(p).startswith("CHANGELOG")
            ]
            leads = prepare.stale_references(refs, docs, head_text, {})
            flagged_files = {lead["file"] for lead in leads}
            self.assertIn("tools/evals/README.md", flagged_files)
            self.assertNotIn("tools/evals/cases/sample/pr.md", flagged_files)
            self.assertNotIn("tools/evals/fixtures/sample/pr.md", flagged_files)


if __name__ == "__main__":
    unittest.main()
