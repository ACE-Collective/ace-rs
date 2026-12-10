#!/usr/bin/env python3
"""Unit tests for prepare.py's build lock, rebase-preserving delta, delta test scope, and verified checks cache."""

import os
import subprocess
import sys
import tempfile
import unittest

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

    def test_checks_script_runs_steps_under_single_bounded_flock(self) -> None:
        packages = {
            "ace-gui": {"name": "ace-gui", "dir": "crates/ace-gui", "lib": True, "deps": set()},
            "ace-wall-clock": {"name": "ace-wall-clock", "dir": "crates/ace-wall-clock", "lib": False, "deps": set()},
        }
        scope = {"workspace": False, "packages": ["ace-gui"], "changed": ["ace-gui"], "outside": [], "reason": "test"}
        exec_prefix = "docker compose -f /a/compose.yaml exec -T -e CI=true dev flock -w 1800 /workspace/target/.ace-build.lock"
        script = prepare.checks_script(
            "/tmp/repo", "/tmp/out", 1, exec_prefix, scope, packages,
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

    def test_delta_falls_back_to_full_on_conflicting_rebase(self) -> None:
        base1 = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "checkout", "-b", "feat")
        write(self.repo, "src/a.rs", "fn a() { 1 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "round 1")
        tree1 = git(self.repo, "rev-parse", "HEAD^{tree}")

        # Main edits the exact same line -> real conflict
        git(self.repo, "checkout", "main")
        write(self.repo, "src/a.rs", "fn a() { 99 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "main conflict")
        base2 = git(self.repo, "rev-parse", "HEAD")

        git(self.repo, "checkout", "feat")
        # Simulate resolved rebased commit
        git(self.repo, "reset", "--hard", base2)
        write(self.repo, "src/a.rs", "fn a() { 100 }\n\n\n\nfn z() {}\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "rebased resolved")
        tree2 = git(self.repo, "rev-parse", "HEAD^{tree}")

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


if __name__ == "__main__":
    unittest.main()
