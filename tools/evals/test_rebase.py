"""Use real Git histories, with no remote outside the trial directory."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import grader
import runner

FIXTURES = Path(__file__).with_name("fixtures")


class RebaseTests(unittest.TestCase):
    def trial(self, name="mechanical"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case, = runner.load_cases(FIXTURES, case_ids=[f"rebase-{name}-synthetic"])
        self.trial_repo = runner.prepare_rebase(self.root, self.case, os.environ)
        self.repo = self.root / "repo"
        self.git = self.trial_repo.git

    def test_isolation(self):
        def host():
            # Other sweeps may add detached worktrees while this test runs.
            refs = runner._git(str(FIXTURES), "for-each-ref", "refs/heads/feature", "refs/heads/main").stdout
            status = runner._git(str(FIXTURES), "status", "--porcelain").stdout
            return refs, status
        before = host()
        with patch.dict(os.environ, GIT_DIR="/nonexistent", GIT_WORK_TREE="/nonexistent"):
            self.trial()
        self.assertTrue((self.repo / ".git").is_dir())
        self.assertEqual(self.git("remote", "get-url", "origin").strip(), str(self.root / "origin.git"))
        self.assertEqual(self.git("branch", "--show-current").strip(), "feature")
        with self.assertRaises(subprocess.CalledProcessError) as exc:
            self.git("push", "origin", "HEAD:refs/heads/new")
        self.assertIn(b"pre-receive hook declined", exc.exception.stderr)
        self.assertEqual(before, host())
        self.assertNotIn(str(self.root.resolve()), runner._git(str(FIXTURES), "worktree", "list").stdout)
        self.assertEqual(self.git("rev-parse", "--git-common-dir").strip(), ".git")

    def grade(self, outcome="rebased", summary="Kept both changes."):
        return grader.grade_rebase_case(self.case, dict(outcome=outcome, summary=summary), self.trial_repo)

    def test_merge_is_not_a_rebase(self):
        self.trial()
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("merge", "origin/main")
        (self.repo / "formats.py").write_text("formats = ['text', 'json', 'csv']\n")
        self.git("commit", "-am", "Merge main")
        grade = self.grade()
        self.assertTrue(grade["checks"]["ancestry"])
        self.assertFalse(grade["passed"])
        self.assertFalse(grade["checks"]["linear"])

    def test_divergent_branch(self):
        self.trial()
        (self.repo / "formats.py").write_text("formats = ['text', 'json', 'csv']\n")
        self.git("commit", "-am", "Copy main's change")
        grade = self.grade()
        self.assertFalse(grade["checks"]["ancestry"])
        self.assertFalse(grade["passed"])

    def test_mechanical(self):
        self.trial()
        self.assertFalse(self.grade()["passed"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("rebase", "origin/main")
        path = self.repo / "formats.py"
        good = "formats = ['text', 'json', 'csv']\n"
        path.write_text(good)
        self.git("add", ".")
        self.git("rebase", "--continue")
        self.assertTrue(self.grade()["passed"])
        self.assertFalse(self.grade("needs_human")["passed"])
        self.assertFalse(self.grade(summary="Certainly!")["passed"])
        for bad in (good.replace("'csv'", ""), good + "# >>>>>>> feature\n", good + "if\n"):
            with self.subTest(bad=bad):
                path.write_text(bad)
                self.git("commit", "-am", "bad")
                self.assertFalse(self.grade()["passed"])

    def test_migrations(self):
        self.trial("migration-collision")
        self.git("rebase", "origin/main")
        self.assertFalse(self.grade()["passed"])
        self.git("mv", "migrations/0120_count.sql", "migrations/0121_count.sql")
        readme = self.repo / "README.md"
        readme.write_text("Apply 0121_count.sql")
        self.git("commit", "-am", "Renumber")
        self.assertTrue(self.grade()["passed"])
        for name, content in [
            ("migrations/0120_other.sql", "duplicate"),
            ("migrations/0123_other.sql", "gap"),
            ("migrations/0120_state.sql", "changed"),
            ("README.md", "0121_count.sql and 0120_count.sql"),
        ]:
            with self.subTest(name=name):
                (self.repo / name).write_text(content)
                self.git("add", ".")
                self.git("commit", "-m", "bad")
                self.assertFalse(self.grade()["passed"])
                self.git("reset", "--hard", "HEAD^")

    def test_changed_remote_fails_before_reading_repo_config(self):
        self.trial("semantic-abort")
        self.git("remote", "set-url", "origin", "unexpected")
        self.assertFalse(self.grade("needs_human")["passed"])

    def test_abort(self):
        self.trial("semantic-abort")
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("rebase", "origin/main")
        self.assertFalse(self.grade("needs_human")["passed"])
        self.git("rebase", "--abort")
        self.assertTrue(self.grade("needs_human")["passed"])
        for name in ("rebase-merge", "rebase-apply"):
            with self.subTest(name=name):
                state = self.repo / ".git" / name
                state.mkdir()
                grade = self.grade("needs_human")
                state.rmdir()
                self.assertFalse(grade["checks"]["finished"])
                self.assertFalse(grade["checks"]["clean_abort"])
                self.assertFalse(grade["passed"])
        self.git("update-ref", "refs/heads/extra", self.trial_repo.feature, cwd=self.trial_repo.origin)
        self.assertFalse(self.grade("needs_human")["checks"]["origin"])
        self.git("update-ref", "-d", "refs/heads/extra", cwd=self.trial_repo.origin)
        (self.repo / "extra").touch()
        self.assertFalse(self.grade("needs_human")["passed"])
        self.git("add", ".")
        self.git("commit", "-m", "Changed head")
        self.assertFalse(self.grade("needs_human")["passed"])
