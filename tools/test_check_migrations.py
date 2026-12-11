#!/usr/bin/env python3
"""Unit tests for tools/check-migrations."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import subprocess
import tempfile
import unittest

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
SCRIPT_PATH = os.path.join(TOOLS_DIR, "check-migrations")
LOADER = importlib.machinery.SourceFileLoader("check_migrations", SCRIPT_PATH)
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
assert SPEC is not None
check_migrations = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(check_migrations)


def git(cwd: str, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    res = subprocess.run(
        ["git", "-C", cwd, *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def write(root: str, rel: str, text: str) -> None:
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fp:
        fp.write(text)


class CheckMigrationsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = os.path.join(self.tmp.name, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-b", "main")
        write(self.repo, "crates/ace-core/migrations/0001_init.sql", "SELECT 1;\n")
        write(self.repo, "crates/ace-core/migrations/0002_second.sql", "SELECT 2;\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "base migrations")
        self.base = git(self.repo, "rev-parse", "HEAD")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_valid_next_migration_passes(self) -> None:
        write(self.repo, "crates/ace-core/migrations/0003_third.sql", "SELECT 3;\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "add 0003")
        self.assertEqual(
            check_migrations.check_repo(self.repo, base=self.base, head="HEAD"),
            [],
        )

    def test_duplicate_version_fails(self) -> None:
        write(self.repo, "crates/ace-core/migrations/0002_other.sql", "SELECT 2;\n")
        errors = check_migrations.check_repo(self.repo, base=self.base)
        self.assertTrue(any("duplicate migration version 2" in e for e in errors), errors)
        self.assertTrue(any("must be greater than base max 2" in e for e in errors), errors)

    def test_gap_in_versions_fails(self) -> None:
        write(self.repo, "crates/ace-core/migrations/0004_skip.sql", "SELECT 4;\n")
        errors = check_migrations.check_repo(self.repo, base=self.base)
        self.assertTrue(any("gap in migration versions before 4 (missing 3)" in e for e in errors), errors)

    def test_invalid_filename_fails(self) -> None:
        write(self.repo, "crates/ace-core/migrations/3_short.sql", "SELECT 3;\n")
        errors = check_migrations.check_repo(self.repo)
        self.assertTrue(any("invalid migration filename" in e for e in errors), errors)

    def test_modified_existing_migration_fails(self) -> None:
        write(self.repo, "crates/ace-core/migrations/0002_second.sql", "SELECT 20;\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "edit 0002")
        errors = check_migrations.check_repo(self.repo, base=self.base, head="HEAD")
        self.assertTrue(any("existing migration" in e and "git status M" in e for e in errors), errors)

    def test_renamed_existing_migration_fails(self) -> None:
        git(
            self.repo,
            "mv",
            "crates/ace-core/migrations/0002_second.sql",
            "crates/ace-core/migrations/0003_second.sql",
        )
        git(self.repo, "commit", "-m", "rename 0002")
        errors = check_migrations.check_repo(self.repo, base=self.base, head="HEAD")
        self.assertTrue(any("existing migration" in e and "git status D" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
