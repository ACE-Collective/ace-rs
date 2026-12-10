#!/usr/bin/env python3
"""Unit tests for factory.py's base-check, rebase routing, pr-draft, and handoff checks."""

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import factory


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


class BaseCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.origin = os.path.join(self.tmp.name, "origin.git")
        self.work = os.path.join(self.tmp.name, "work")
        subprocess.run(["git", "init", "--bare", "-b", "main", self.origin], capture_output=True, check=True)
        subprocess.run(["git", "clone", self.origin, self.work], capture_output=True, check=True)
        write(self.work, "src/lib.rs", "fn a() {}\n\n\n\nfn z() {}\n")
        write(self.work, "crates/ace-core/migrations/0108_init.sql", "SELECT 1;\n")
        git(self.work, "add", ".")
        git(self.work, "commit", "-m", "initial")
        git(self.work, "push", "-u", "origin", "main")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def make_branch_and_advance_main(self, branch_files: dict[str, str], main_files: dict[str, str]) -> str:
        git(self.work, "checkout", "-b", "factory/99-test", "origin/main")
        for rel, text in branch_files.items():
            write(self.work, rel, text)
        git(self.work, "add", ".")
        git(self.work, "commit", "-m", "branch work")
        branch_head = git(self.work, "rev-parse", "HEAD")

        git(self.work, "checkout", "main")
        for rel, text in main_files.items():
            write(self.work, rel, text)
        git(self.work, "add", ".")
        git(self.work, "commit", "-m", "main moved")
        git(self.work, "push", "origin", "main")

        git(self.work, "checkout", "factory/99-test")
        return branch_head

    def test_unrelated_commits_do_not_request_rebase(self) -> None:
        head = self.make_branch_and_advance_main(
            {"src/branch_only.rs": "pub fn b() {}\n"},
            {"src/main_only.rs": "pub fn m() {}\n"},
        )
        res = factory.base_check(self.work, head, "main")
        self.assertEqual(res["behind"], 1)
        self.assertEqual(res["overlap"], [])
        self.assertEqual(res["conflicts"], [])
        self.assertEqual(res["migration_conflicts"], [])
        self.assertFalse(res["rebase"])

    def test_non_conflicting_overlap_requests_rebase(self) -> None:
        head = self.make_branch_and_advance_main(
            {"src/lib.rs": "fn a() { 1 }\n\n\n\nfn z() {}\n"},
            {"src/lib.rs": "fn a() {}\n\n\n\nfn z() { 2 }\n"},
        )
        res = factory.base_check(self.work, head, "main")
        self.assertEqual(res["overlap"], ["src/lib.rs"])
        self.assertEqual(res["conflicts"], [])
        self.assertTrue(res["rebase"])

    def test_content_conflict_is_reported(self) -> None:
        head = self.make_branch_and_advance_main(
            {"src/lib.rs": "fn a() { 1 }\n\n\n\nfn z() {}\n"},
            {"src/lib.rs": "fn a() { 2 }\n\n\n\nfn z() {}\n"},
        )
        res = factory.base_check(self.work, head, "main")
        self.assertEqual(res["conflicts"], ["src/lib.rs"])
        self.assertTrue(res["rebase"])

    def test_same_number_migration_collision_requests_rebase(self) -> None:
        head = self.make_branch_and_advance_main(
            {"crates/ace-core/migrations/0109_branch.sql": "SELECT 1;\n"},
            {"crates/ace-core/migrations/0109_main.sql": "SELECT 2;\n"},
        )
        res = factory.base_check(self.work, head, "main")
        self.assertEqual(res["overlap"], [])
        self.assertEqual(res["conflicts"], [])
        self.assertEqual(res["migration_conflicts"], ["crates/ace-core/migrations/0109_branch.sql"])
        self.assertTrue(res["rebase"])

    def test_lower_number_migration_collision_requests_rebase(self) -> None:
        head = self.make_branch_and_advance_main(
            {"crates/ace-core/migrations/0109_branch.sql": "SELECT 1;\n"},
            {"crates/ace-core/migrations/0110_main.sql": "SELECT 2;\n"},
        )
        res = factory.base_check(self.work, head, "main")
        self.assertEqual(res["migration_conflicts"], ["crates/ace-core/migrations/0109_branch.sql"])
        self.assertTrue(res["rebase"])

    def test_higher_number_migration_is_not_a_collision(self) -> None:
        head = self.make_branch_and_advance_main(
            {"crates/ace-core/migrations/0110_branch.sql": "SELECT 1;\n"},
            {"crates/ace-core/migrations/0109_main.sql": "SELECT 2;\n"},
        )
        res = factory.base_check(self.work, head, "main")
        self.assertEqual(res["migration_conflicts"], [])
        self.assertFalse(res["rebase"])


class ProgressAndRoutingTests(unittest.TestCase):
    def make_ctx(self) -> factory.Context:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {
            "ace-rs": {"name": "ace-rs", "path": "/tmp/ace-rs", "public": True, "host": "github", "slug": ctx.slug, "config": {}}
        }
        return ctx

    def make_pr(
        self,
        *,
        draft: bool = True,
        head_reviewed: bool = False,
        verdict: str | None = None,
        held: str | None = None,
        rounds: int = 0,
        rebases: int = 0,
        human_comments: list[dict] | None = None,
    ) -> dict:
        last_review = {"head": "a" * 40, "verdict": verdict, "held": held} if verdict or held else None
        return {
            "repo": "ace-rs",
            "id": 92,
            "title": "Test PR",
            "state": "open",
            "draft": draft,
            "branch": "factory/86-test",
            "head": "a" * 40,
            "url": "https://github.com/ACE-Collective/ace-rs/pull/92",
            "labels": ["two-way door"],
            "progress": {
                "rounds_since_stop": rounds,
                "rebases_since_stop": rebases,
                "last_review": last_review,
                "reviewed_head": "a" * 40 if head_reviewed else None,
                "head_reviewed": head_reviewed,
                "human_comments": human_comments or [],
            },
        }

    def clean_base(self, **overrides) -> dict:
        base = {
            "base": "main",
            "behind": 0,
            "overlap": [],
            "conflicts": [],
            "migration_conflicts": [],
            "rebase": False,
        }
        base.update(overrides)
        return base

    def run_state(self, pr: dict, base: dict, labels: list[str] | None = None) -> dict:
        ctx = self.make_ctx()
        ticket_info = {
            "ticket": "86",
            "kind": "github",
            "id": 86,
            "title": "Test",
            "body": "",
            "state": "open",
            "closed": False,
            "labels": labels if labels is not None else [factory.IN_PROGRESS],
            "assignees": ["bot"],
            "url": "https://github.com/ACE-Collective/ace-rs/issues/86",
            "comments": [],
        }
        with (
            mock.patch.object(factory, "read_ticket", return_value=ticket_info),
            mock.patch.object(factory, "gh_me", return_value="bot"),
            mock.patch.object(factory, "remote_branches", return_value=["factory/86-test"]),
            mock.patch.object(factory, "list_ticket_prs", return_value=[pr]),
            mock.patch.object(factory, "pr_base_check", return_value=base),
        ):
            return factory.ticket_state(ctx, "86")

    def test_rebase_comment_is_factory_and_tracks_rebases_since_stop(self) -> None:
        comments = factory.classify([
            {"author": "bot", "at": "2026-12-09T01:00:00Z", "url": "", "body": f"rebased\n\n{factory.marker('rebase', {'ticket': '86'})}"},
            {"author": "bot", "at": "2026-12-09T02:00:00Z", "url": "", "body": f"stopped\n\n{factory.marker('stop', {'ticket': '86'})}"},
            {"author": "human", "at": "2026-12-09T03:00:00Z", "url": "", "body": "please fix"},
            {"author": "bot", "at": "2026-12-09T04:00:00Z", "url": "", "body": f"rebased\n\n{factory.marker('rebase', {'ticket': '86'})}"},
        ])
        self.assertEqual(comments[0]["role"], "factory")
        self.assertEqual(comments[3]["role"], "factory")
        prog = factory.pr_progress(comments, "a" * 40)
        self.assertEqual(prog["rebases_since_stop"], 1)
        # Rebase does not answer a human comment
        self.assertEqual(len(prog["human_comments"]), 1)

    def test_unreviewed_draft_with_conflicts_routes_to_rebase(self) -> None:
        state = self.run_state(self.make_pr(), self.clean_base(conflicts=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "rebase")
        self.assertEqual(state["repo"], "ace-rs")

    def test_unreviewed_draft_with_overlap_routes_to_rebase(self) -> None:
        state = self.run_state(self.make_pr(), self.clean_base(overlap=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "rebase")

    def test_unreviewed_draft_behind_without_overlap_routes_to_review(self) -> None:
        state = self.run_state(self.make_pr(), self.clean_base(behind=5, rebase=False))
        self.assertEqual(state["next"], "review")

    def test_shipped_draft_with_drift_before_promote_routes_to_rebase(self) -> None:
        pr = self.make_pr(draft=True, head_reviewed=True, verdict="ship", rounds=1)
        state = self.run_state(pr, self.clean_base(overlap=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "rebase")

    def test_shipped_draft_clean_routes_to_promote(self) -> None:
        pr = self.make_pr(draft=True, head_reviewed=True, verdict="ship", rounds=1)
        state = self.run_state(pr, self.clean_base(behind=3, rebase=False))
        self.assertEqual(state["next"], "promote")

    def test_promoted_pr_with_conflicts_auto_refreshes_via_rebase(self) -> None:
        pr = self.make_pr(draft=False, head_reviewed=True, verdict="ship", rounds=1)
        state = self.run_state(pr, self.clean_base(conflicts=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "rebase")

    def test_promoted_pr_with_migration_collision_auto_refreshes_via_rebase(self) -> None:
        pr = self.make_pr(draft=False, head_reviewed=True, verdict="ship", rounds=1)
        state = self.run_state(
            pr,
            self.clean_base(migration_conflicts=["crates/ace-core/migrations/0109_a.sql"], rebase=True),
        )
        self.assertEqual(state["next"], "rebase")

    def test_promoted_pr_with_non_conflicting_overlap_stays_done(self) -> None:
        pr = self.make_pr(draft=False, head_reviewed=True, verdict="ship", rounds=1)
        state = self.run_state(pr, self.clean_base(overlap=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "done")

    def test_human_comments_still_route_to_rework_even_with_conflicts(self) -> None:
        pr = self.make_pr(human_comments=[{"author": "alice", "at": "2026-12-09T05:00:00Z", "url": "", "body": "change X"}])
        state = self.run_state(pr, self.clean_base(conflicts=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "rework")

    def test_fix_first_verdict_routes_to_rework_even_with_conflicts(self) -> None:
        pr = self.make_pr(head_reviewed=True, verdict="fix-first", rounds=1)
        state = self.run_state(pr, self.clean_base(conflicts=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "rework")

    def test_rebase_cap_escalates_to_needs_human(self) -> None:
        pr = self.make_pr(rebases=factory.MAX_REBASES)
        state = self.run_state(pr, self.clean_base(conflicts=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "needs-human")

    def test_promoted_rebase_cap_escalates_to_needs_human(self) -> None:
        pr = self.make_pr(draft=False, head_reviewed=True, verdict="ship", rebases=factory.MAX_REBASES)
        state = self.run_state(pr, self.clean_base(conflicts=["src/lib.rs"], rebase=True))
        self.assertEqual(state["next"], "needs-human")


class HandoffAndDraftTests(unittest.TestCase):
    def base_handoff(self, **overrides) -> dict:
        data = {
            "task": "rebase",
            "repo": "ace-rs",
            "ticket": "86",
            "pr_url": "https://github.com/ACE-Collective/ace-rs/pull/92",
            "branch": "factory/86-test",
            "head_sha": "a" * 40,
            "verdict": None,
            "findings_open": [],
            "next_state": "review",
            "stop_reason": None,
        }
        data.update(overrides)
        return data

    def test_rebase_handoff_is_valid(self) -> None:
        self.assertEqual(factory.handoff_problems(self.base_handoff()), [])

    def test_review_deferring_to_rebase_allows_null_verdict(self) -> None:
        data = self.base_handoff(task="review", verdict=None, next_state="rebase")
        self.assertEqual(factory.handoff_problems(data), [])

    def test_review_routing_to_rework_still_requires_verdict(self) -> None:
        data = self.base_handoff(task="review", verdict=None, next_state="rework")
        self.assertTrue(factory.handoff_problems(data))

    def test_pr_draft_github_converts_ready_pr(self) -> None:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {"ace-rs": {"name": "ace-rs", "host": "github", "public": True}}
        pr = {"repo": "ace-rs", "id": 92, "draft": False, "url": "https://github.com/ACE-Collective/ace-rs/pull/92"}
        with (
            mock.patch.object(factory, "find_pr", return_value=pr),
            mock.patch.object(factory, "gh") as gh_mock,
        ):
            res = factory.pr_draft(ctx, "86", "ace-rs")
        gh_mock.assert_called_once_with("/tmp/ace-rs", "pr", "ready", "--undo", "92", "--repo", "ACE-Collective/ace-rs")
        self.assertFalse(res["already_draft"])

    def test_pr_draft_is_noop_when_already_draft(self) -> None:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {"ace-rs": {"name": "ace-rs", "host": "github", "public": True}}
        pr = {"repo": "ace-rs", "id": 92, "draft": True, "url": "https://github.com/ACE-Collective/ace-rs/pull/92"}
        with (
            mock.patch.object(factory, "find_pr", return_value=pr),
            mock.patch.object(factory, "gh") as gh_mock,
        ):
            res = factory.pr_draft(ctx, "86", "ace-rs")
        gh_mock.assert_not_called()
        self.assertTrue(res["already_draft"])

    def test_pr_draft_ado_converts_ready_pr(self) -> None:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {
            "site": {
                "name": "site",
                "host": "azure-devops",
                "public": False,
                "config": {"azure_devops": {"organization": "https://dev.azure.com/example"}},
            }
        }
        pr = {"repo": "site", "id": 15, "draft": False, "url": "https://dev.azure.com/example/pr/15"}
        with (
            mock.patch.object(factory, "find_pr", return_value=pr),
            mock.patch.object(factory, "az") as az_mock,
        ):
            res = factory.pr_draft(ctx, "ado:10", "site")
        az_mock.assert_called_once_with(
            "repos", "pr", "update", "--id", "15", "--organization", "https://dev.azure.com/example", "--draft", "true"
        )
        self.assertFalse(res["already_draft"])


if __name__ == "__main__":
    unittest.main()
