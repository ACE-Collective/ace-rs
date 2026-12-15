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

    def test_changed_files_splits_kept_and_removed_files_a_renames_old_path_among_the_removed(self) -> None:
        write(self.work, "gone.tf", "# gone\n")
        write(self.work, "old.tf", "# a file long enough that git sees its move as a rename\n" * 5)
        git(self.work, "add", ".")
        git(self.work, "commit", "-m", "more files")
        git(self.work, "push", "origin", "main")
        git(self.work, "checkout", "-b", "factory/98-test")
        git(self.work, "rm", "-q", "gone.tf")
        git(self.work, "mv", "old.tf", "new.tf")
        write(self.work, "src/lib.rs", "fn a() {}\n")
        write(self.work, "untracked.tf", "# not added yet\n")
        git(self.work, "commit", "-qm", "delete, rename, change")
        kept, deleted = factory.changed_files(self.work, "main")
        self.assertEqual(kept, ["new.tf", "src/lib.rs", "untracked.tf"])
        self.assertEqual(deleted, ["gone.tf", "old.tf"])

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

    def test_ship_verdict_resets_rounds_since_stop_for_post_rebase_reviews(self) -> None:
        comments = factory.classify([
            {"author": "bot", "at": "2026-12-10T01:00:00Z", "url": "", "body": f"r1\n\n{factory.marker('review', {'round': 1, 'head': '1'*40, 'verdict': 'rework'})}"},
            {"author": "bot", "at": "2026-12-10T02:00:00Z", "url": "", "body": f"r2\n\n{factory.marker('review', {'round': 2, 'head': '2'*40, 'verdict': 'ship'})}"},
            {"author": "bot", "at": "2026-12-10T03:00:00Z", "url": "", "body": f"reb1\n\n{factory.marker('rebase', {'ticket': '64'})}"},
            {"author": "bot", "at": "2026-12-10T04:00:00Z", "url": "", "body": f"r3\n\n{factory.marker('review', {'round': 3, 'head': '3'*40, 'verdict': 'fix-first'})}"},
            {"author": "bot", "at": "2026-12-10T05:00:00Z", "url": "", "body": f"reb2\n\n{factory.marker('rebase', {'ticket': '64'})}"},
            {"author": "bot", "at": "2026-12-10T06:00:00Z", "url": "", "body": f"r4\n\n{factory.marker('review', {'round': 4, 'head': '4'*40, 'verdict': 'rework'})}"},
        ])
        prog = factory.pr_progress(comments, "4" * 40)
        # Rounds 1 and 2 shipped; only post-ship rounds 3 and 4 count toward MAX_ROUNDS,
        # while rebases_since_stop still tracks both rebases toward MAX_REBASES.
        self.assertEqual(prog["rounds_since_stop"], 2)
        self.assertEqual(prog["rebases_since_stop"], 2)

        # Without a ship verdict, 4 unshipped rounds still hit MAX_ROUNDS.
        unshipped = factory.classify([
            {"author": "bot", "at": f"2026-12-10T0{i}:00:00Z", "url": "",
             "body": f"r{i}\n\n{factory.marker('review', {'round': i, 'head': str(i)*40, 'verdict': 'fix-first'})}"}
            for i in range(1, 5)
        ])
        self.assertEqual(factory.pr_progress(unshipped, "4" * 40)["rounds_since_stop"], 4)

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


class BuildLockAndHostFdTests(unittest.TestCase):
    def test_dev_exec_for_wraps_with_bounded_flock(self) -> None:
        with (
            mock.patch.object(factory, "compose_file", return_value="/tmp/ace-rs/compose.yaml"),
            mock.patch.object(factory, "has_dev_service", return_value=True),
            mock.patch.object(factory, "dev_container_mounts", return_value=[("/tmp/ace-rs", "/workspace")]),
        ):
            cpath, prefix = factory.dev_exec_for("/tmp/ace-rs", "/tmp/ace-rs/.claude/worktrees/factory-99")
        self.assertEqual(cpath, "/workspace/.claude/worktrees/factory-99")
        self.assertIsNotNone(prefix)
        self.assertIn("flock -w 1800 /workspace/target/.ace-build.lock", prefix)

    def test_dev_exec_for_uses_dev_build_slot_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.realpath(tmp)
            os.makedirs(os.path.join(repo, "tools"))
            with open(os.path.join(repo, "tools", "dev-build-slot"), "w", encoding="utf-8") as fp:
                fp.write("#!/bin/sh\n")
            wt = os.path.join(repo, ".claude", "worktrees", "factory-99")
            with (
                mock.patch.object(factory, "compose_file", return_value=os.path.join(repo, "compose.yaml")),
                mock.patch.object(factory, "has_dev_service", return_value=True),
                mock.patch.object(factory, "dev_container_mounts", return_value=[(repo, "/workspace")]),
                mock.patch.dict(os.environ, {
                    "ACE_RS_BUILD_SLOTS": "2",
                    "ACE_RS_BUILD_SLOT_RESERVE_GB": "25",
                    "ACE_RS_TARGET_CAP_GB": "15",
                }, clear=False),
            ):
                cpath, prefix = factory.dev_exec_for(repo, wt)
        self.assertEqual(cpath, "/workspace/.claude/worktrees/factory-99")
        self.assertIsNotNone(prefix)
        self.assertIn("sh /workspace/tools/dev-build-slot", prefix)
        self.assertIn("-e ACE_RS_BUILD_SLOTS=2", prefix)
        self.assertIn("-e ACE_RS_BUILD_SLOT_RESERVE_GB=25", prefix)
        self.assertIn("-e ACE_RS_TARGET_CAP_GB=15", prefix)

    def test_max_concurrent_runs_scales_with_detected_build_slots(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACE_RS_FACTORY_MAX_CONCURRENT", None)
            with mock.patch.object(factory, "detect_build_slots", return_value={"slots": 1, "source": "dev-build-slot"}):
                self.assertEqual(factory.max_concurrent_runs(repo_main="/tmp/ace-rs"), 3)
            with mock.patch.object(factory, "detect_build_slots", return_value={"slots": 2, "source": "dev-build-slot"}):
                self.assertEqual(factory.max_concurrent_runs(repo_main="/tmp/ace-rs"), 4)
            with mock.patch.object(factory, "detect_build_slots", return_value={"slots": 3, "source": "dev-build-slot"}):
                self.assertEqual(factory.max_concurrent_runs(repo_main="/tmp/ace-rs"), 5)
            # Explicit override still wins
            with mock.patch.object(factory, "detect_build_slots", return_value={"slots": 3, "source": "dev-build-slot"}):
                self.assertEqual(factory.max_concurrent_runs(override=2, repo_main="/tmp/ace-rs"), 2)

    def test_parse_slot_description_parses_key_values(self) -> None:
        parsed = factory.parse_slot_description("slots=2 mode=auto max=2 free_gb=44 reserve_gb=20 slot_size_gb=20\n")
        self.assertEqual(parsed["slots"], 2)
        self.assertEqual(parsed["mode"], "auto")
        self.assertEqual(parsed["max"], 2)
        self.assertEqual(parsed["free_gb"], 44)
        self.assertEqual(parsed["reserve_gb"], 20)
        self.assertEqual(parsed["slot_size_gb"], 20)

    def test_host_fd_check_fails_when_free_fds_low(self) -> None:
        res = factory.evaluate_host_fds(maxfiles=65535, num_files=55000)
        self.assertFalse(res["ok"])
        self.assertIn("fix", res)

    def test_host_fd_check_warns_when_maxfiles_below_concurrent_floor(self) -> None:
        res = factory.evaluate_host_fds(maxfiles=65535, num_files=25000)
        self.assertTrue(res["ok"])
        self.assertIn("warning", res)
        self.assertIn("kern.maxfiles", res["warning"])
        self.assertIn("make host-setup", res["warning"])

    def test_host_fd_check_clean_when_raised(self) -> None:
        res = factory.evaluate_host_fds(maxfiles=524288, num_files=30000)
        self.assertTrue(res["ok"])
        self.assertNotIn("warning", res)


class ConcurrencyAndOverlapTests(unittest.TestCase):
    def make_ctx(self) -> factory.Context:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {"ace-rs": {"name": "ace-rs", "host": "github", "public": True}}
        return ctx

    def test_extract_crates_finds_workspace_crate_names(self) -> None:
        text = "Fix ace-gui alert list and crates/ace-service/src/alerts.rs timeout"
        self.assertEqual(factory.extract_crates(text), {"ace-gui", "ace-service"})

    def test_claim_refuses_when_at_concurrency_cap(self) -> None:
        ctx = self.make_ctx()
        state = {"next": "implement", "why": "ready", "me": "alice", "labels": [factory.READY]}
        active = [
            {"ticket": "82", "title": "Fix ace-gui", "crates": ["ace-gui"]},
            {"ticket": "83", "title": "Fix ace-core", "crates": ["ace-core"]},
            {"ticket": "84", "title": "Fix ace-api", "crates": ["ace-api"]},
        ]
        with (
            mock.patch.object(ctx, "state", return_value=state),
            mock.patch.object(factory, "in_progress_tickets", return_value=active),
            mock.patch.object(factory, "set_labels") as set_labels,
        ):
            with self.assertRaises(factory.FactoryError) as err:
                factory.claim(ctx, "85", max_concurrent=3)
        self.assertIn("3/3", str(err.exception))
        self.assertIn("82", str(err.exception))
        set_labels.assert_not_called()

    def test_claim_allows_resuming_already_in_progress_ticket_at_cap(self) -> None:
        ctx = self.make_ctx()
        state = {"next": "review", "why": "open PR", "me": "alice", "labels": [factory.IN_PROGRESS]}
        active = [
            {"ticket": "82", "title": "Fix ace-gui", "crates": ["ace-gui"]},
            {"ticket": "83", "title": "Fix ace-core", "crates": ["ace-core"]},
            {"ticket": "85", "title": "Fix ace-api", "crates": ["ace-api"]},
        ]
        with (
            mock.patch.object(ctx, "state", return_value=state),
            mock.patch.object(factory, "in_progress_tickets", return_value=active),
            mock.patch.object(ctx, "read", return_value={"title": "Fix ace-api", "body": ""}),
            mock.patch.object(factory, "set_labels") as set_labels,
        ):
            res = factory.claim(ctx, "85", max_concurrent=3)
        self.assertEqual(res["claimed"], "85")
        set_labels.assert_called_once()

    def test_claim_force_overrides_concurrency_cap_and_reports_crate_overlap(self) -> None:
        ctx = self.make_ctx()
        state = {"next": "implement", "why": "ready", "me": "alice", "labels": [factory.READY]}
        active = [
            {"ticket": "82", "title": "Fix ace-gui list", "crates": ["ace-gui"]},
            {"ticket": "83", "title": "Fix ace-core", "crates": ["ace-core"]},
            {"ticket": "84", "title": "Fix ace-api", "crates": ["ace-api"]},
        ]
        with (
            mock.patch.object(ctx, "state", return_value=state),
            mock.patch.object(factory, "in_progress_tickets", return_value=active),
            mock.patch.object(ctx, "read", return_value={"title": "Fix ace-gui alert", "body": ""}),
            mock.patch.object(factory, "set_labels"),
        ):
            res = factory.claim(ctx, "85", max_concurrent=3, force=True)
        self.assertEqual(res["claimed"], "85")
        self.assertEqual(res["overlap_warnings"], [{"ticket": "82", "crates": ["ace-gui"]}])

    def test_ready_reports_active_slots_and_crate_overlaps(self) -> None:
        ctx = self.make_ctx()
        gh_ready = [
            {"number": 90, "title": "ace-gui cleanup", "body": "", "labels": [], "assignees": [], "url": "https://example/90"},
            {"number": 91, "title": "ace-mod-rdap fix", "body": "", "labels": [], "assignees": [], "url": "https://example/91"},
        ]
        active = [{"ticket": "82", "title": "Fix ace-gui list", "crates": ["ace-gui"]}]
        with (
            mock.patch.object(factory, "gh", return_value=__import__("json").dumps(gh_ready)),
            mock.patch.object(factory, "in_progress_tickets", return_value=active),
            mock.patch.object(factory, "stale_prs", return_value={"needs_rebase": [{"ticket": "58"}], "requeued": []}),
        ):
            res = factory.ready(ctx, max_concurrent=3)
        self.assertEqual(res["needs_rebase"], [{"ticket": "58"}])
        self.assertEqual(res["active_count"], 1)
        self.assertEqual(res["max_concurrent"], 3)
        self.assertEqual(res["slots_available"], 2)
        self.assertEqual(res["ready"][0]["overlaps_in_progress"], [{"ticket": "82", "crates": ["ace-gui"]}])
        self.assertEqual(res["ready"][1]["overlaps_in_progress"], [])

    def test_extract_files_and_likely_migration_detect_hotspots(self) -> None:
        text = "Fix alert.rs warning logs and crates/ace-core/src/lib.rs; keep mod.rs untouched"
        self.assertEqual(factory.extract_files(text), {"alert.rs", "crates/ace-core/src/lib.rs"})
        self.assertTrue(factory.likely_migration("Add a nullable depth column on queue.tasks"))
        self.assertTrue(factory.likely_migration("Renumber migrations/0113_task_depth.sql"))
        self.assertFalse(factory.likely_migration("Log alert UUID in alert.rs warning logs"))

    def test_claim_refuses_same_file_and_dual_migration_overlap_with_open_prs_unless_forced(self) -> None:
        ctx = self.make_ctx()
        state = {"next": "implement", "why": "ready", "me": "alice", "labels": [factory.READY]}
        open_prs = [{
            "ticket": "106",
            "pr_id": 108,
            "draft": False,
            "url": "https://github.com/ACE-Collective/ace-rs/pull/108",
            "crates": ["ace-gui"],
            "files": ["crates/ace-gui/src/alert.rs", "crates/ace-gui/tests/gui.rs"],
            "likely_migration": False,
        }]
        with (
            mock.patch.object(ctx, "state", return_value=state),
            mock.patch.object(factory, "in_progress_tickets", return_value=[]),
            mock.patch.object(factory, "open_factory_pr_targets", return_value=open_prs),
            mock.patch.object(ctx, "read", return_value={"title": "Fix warning in alert.rs", "body": ""}),
            mock.patch.object(factory, "set_labels") as set_labels,
        ):
            with self.assertRaises(factory.FactoryError) as err:
                factory.claim(ctx, "105", max_concurrent=4)
        self.assertIn("alert.rs", str(err.exception))
        self.assertIn("106", str(err.exception))
        set_labels.assert_not_called()

        # --force overrides file conflict and reports it
        with (
            mock.patch.object(ctx, "state", return_value=state),
            mock.patch.object(factory, "in_progress_tickets", return_value=[]),
            mock.patch.object(factory, "open_factory_pr_targets", return_value=open_prs),
            mock.patch.object(ctx, "read", return_value={"title": "Fix warning in alert.rs", "body": ""}),
            mock.patch.object(factory, "set_labels") as set_labels,
        ):
            res = factory.claim(ctx, "105", max_concurrent=4, force=True)
        self.assertEqual(res["claimed"], "105")
        self.assertEqual(res["file_overlaps"], [{"ticket": "106", "files": ["alert.rs"]}])
        set_labels.assert_called_once()

        # Dual migration refusal against an open promoted PR with a migration
        mig_prs = [{
            "ticket": "40",
            "pr_id": 138,
            "draft": False,
            "url": "https://github.com/ACE-Collective/ace-rs/pull/138",
            "crates": ["ace-core"],
            "files": ["crates/ace-core/migrations/0113_task_depth.sql"],
            "likely_migration": True,
        }]
        with (
            mock.patch.object(ctx, "state", return_value=state),
            mock.patch.object(factory, "in_progress_tickets", return_value=[]),
            mock.patch.object(factory, "open_factory_pr_targets", return_value=mig_prs),
            mock.patch.object(ctx, "read", return_value={"title": "Add column to analysis.observables", "body": "Requires a new migration."}),
            mock.patch.object(factory, "set_labels") as set_labels,
        ):
            with self.assertRaises(factory.FactoryError) as err:
                factory.claim(ctx, "61", max_concurrent=4)
        self.assertIn("migration", str(err.exception).lower())
        self.assertIn("40", str(err.exception))
        set_labels.assert_not_called()

    def test_ready_builds_non_overlapping_recommended_batch(self) -> None:
        ctx = self.make_ctx()
        gh_ready = [
            {"number": 40, "title": "Add depth column on queue.tasks", "body": "Needs a new migration in ace-core", "labels": [], "assignees": [], "url": "https://example/40"},
            {"number": 61, "title": "Add added_by column on observables", "body": "Needs a new migration in ace-service", "labels": [], "assignees": [], "url": "https://example/61"},
            {"number": 105, "title": "Fix alert.rs warning", "body": "In ace-gui alert.rs", "labels": [], "assignees": [], "url": "https://example/105"},
            {"number": 106, "title": "Another alert.rs warning", "body": "In ace-gui alert.rs", "labels": [], "assignees": [], "url": "https://example/106"},
            {"number": 94, "title": "Log RDAP error in ace-mod-rdap", "body": "", "labels": [], "assignees": [], "url": "https://example/94"},
        ]
        with (
            mock.patch.object(factory, "gh", return_value=__import__("json").dumps(gh_ready)),
            mock.patch.object(factory, "in_progress_tickets", return_value=[]),
            mock.patch.object(factory, "open_factory_pr_targets", return_value=[]),
            mock.patch.object(factory, "stale_prs", return_value={"needs_rebase": [], "requeued": []}),
        ):
            res = factory.ready(ctx, max_concurrent=4)
        # Picks #40 (first migration), skips #61 (second migration), picks #105 (ace-gui),
        # skips #106 (overlaps #105 on ace-gui/alert.rs), picks #94 (disjoint ace-mod-rdap).
        self.assertEqual(res["recommended_batch"], ["40", "105", "94"])

    def test_verify_invokes_prepare_verify_with_worktree_and_dev_exec(self) -> None:
        ctx = self.make_ctx()
        ctx.repos["ace-rs"]["path"] = "/tmp/ace-rs"
        fake_out = __import__("json").dumps({
            "ok": True, "cached": False, "tree": "a" * 40, "merge_base": "b" * 40,
            "verified_at": "2026-12-10T00:00:00+00:00", "checks_txt": "/tmp/checks.txt",
        })
        proc = mock.Mock(returncode=0, stdout=fake_out, stderr="")
        with (
            mock.patch.object(factory, "find_worktree", return_value="/tmp/ace-rs/.claude/worktrees/factory-99"),
            mock.patch.object(factory, "dev_exec_for", return_value=("/workspace/.claude/worktrees/factory-99", "docker compose exec -T dev flock -w 1800 /workspace/target/.ace-build.lock")),
            mock.patch.object(factory, "base_branch", return_value="main"),
            mock.patch.object(factory, "git", return_value=""),
            mock.patch.object(factory.subprocess, "run", return_value=proc) as run_mock,
        ):
            res = factory.verify_worktree(ctx, "99", "ace-rs")
        self.assertTrue(res["ok"])
        cmd = run_mock.call_args[0][0]
        self.assertIn("--verify", cmd)
        self.assertIn("--repo", cmd)
        self.assertIn("/tmp/ace-rs/.claude/worktrees/factory-99", cmd)
        self.assertIn("--base", cmd)
        self.assertIn("origin/main", cmd)
        self.assertIn("--exec", cmd)

    def test_ensure_one_worktree_reports_clean_and_head_on_reuse(self) -> None:
        repo = {"name": "ace-rs", "path": "/tmp/ace-rs"}
        ticket = factory.parse_ticket("88")

        def fake_git(cwd: str, *args: str, check: bool = True) -> str:
            if args == ("rev-parse", "--abbrev-ref", "HEAD"):
                return "factory/88-test\n"
            if args == ("rev-parse", "HEAD"):
                return "a" * 40 + "\n"
            if args == ("status", "--porcelain"):
                return " M crates/ace-core/src/lib.rs\n"
            return ""

        with (
            mock.patch.object(factory, "find_worktree", return_value="/tmp/ace-rs/.claude/worktrees/factory-88"),
            mock.patch.object(factory, "git", side_effect=fake_git),
            mock.patch.object(factory, "dev_exec_for", return_value=("/workspace/.claude/worktrees/factory-88", "docker compose exec -T dev")),
        ):
            res = factory.ensure_one_worktree(repo, ticket, "test")
        self.assertTrue(res["reused"])
        self.assertEqual(res["head"], "a" * 40)
        self.assertFalse(res["clean"])

    def test_models_config_defaults_without_local_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = factory.models_config(tmp)
        self.assertEqual(res["source"], "default")
        self.assertEqual(res["tiers"]["heavy"]["model"], "inherit")
        self.assertEqual(res["tiers"]["standard"]["model"], "auto-standard")
        self.assertEqual(res["tiers"]["fast"]["model"], "auto-fast")
        self.assertEqual(res["tasks"]["implement"]["tier"], "heavy")
        self.assertEqual(res["tasks"]["review_dimension"]["tier"], "heavy")
        self.assertEqual(res["tasks"]["review_dimension"]["model"], "inherit")
        self.assertEqual(res["tasks"]["rebase"]["tier"], "standard")
        self.assertEqual(res["tasks"]["promote"]["tier"], "inline")

    def test_models_config_reads_local_toml_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = os.path.join(tmp, "local", "factory")
            os.makedirs(cfg_dir)
            with open(os.path.join(cfg_dir, "models.toml"), "w", encoding="utf-8") as fp:
                fp.write(
                    '[tiers.heavy]\n'
                    'model = "model-a"\n'
                    'reasoning_effort = "high"\n'
                    '\n'
                    '[tiers.standard]\n'
                    'model = "model-b"\n'
                    'reasoning_effort = "medium"\n'
                    '\n'
                    '[tiers.fast]\n'
                    'model = "model-c"\n'
                    'reasoning_effort = "low"\n'
                    '\n'
                    '[tasks]\n'
                    'rebase = "heavy"\n'
                    'verify_batch = { model = "model-custom", reasoning_effort = "low" }\n'
                )
            res = factory.models_config(tmp)
        self.assertEqual(res["source"], "local/factory/models.toml")
        self.assertEqual(res["tiers"]["standard"], {"model": "model-b", "reasoning_effort": "medium"})
        self.assertEqual(res["tasks"]["rebase"]["tier"], "heavy")
        self.assertEqual(res["tasks"]["rebase"]["model"], "model-a")
        self.assertEqual(res["tasks"]["rebase"]["reasoning_effort"], "high")
        self.assertEqual(res["tasks"]["verify_batch"]["model"], "model-custom")
        self.assertEqual(res["tasks"]["verify_batch"]["reasoning_effort"], "low")
        self.assertEqual(res["tasks"]["backlog_triage"]["model"], "model-c")

    def test_models_config_rejects_unknown_tier_or_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = os.path.join(tmp, "local", "factory")
            os.makedirs(cfg_dir)
            with open(os.path.join(cfg_dir, "models.toml"), "w", encoding="utf-8") as fp:
                fp.write('[tiers.ultra]\nmodel = "x"\n')
            with self.assertRaises(factory.FactoryError) as err:
                factory.models_config(tmp)
            self.assertIn("ultra", str(err.exception))

            with open(os.path.join(cfg_dir, "models.toml"), "w", encoding="utf-8") as fp:
                fp.write('[tasks]\nunknown_task = "fast"\n')
            with self.assertRaises(factory.FactoryError) as err:
                factory.models_config(tmp)
            self.assertIn("unknown_task", str(err.exception))


class SiteFollowupTests(unittest.TestCase):
    def make_ctx(self) -> factory.Context:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {
            "ace-rs": {
                "name": "ace-rs",
                "path": "/tmp/ace-rs",
                "public": True,
                "host": "github",
                "slug": ctx.slug,
                "config": {},
            },
            "site-a": {
                "name": "site-a",
                "path": "/tmp/site-a",
                "public": False,
                "host": "azure-devops",
                "config": {
                    "azure_devops": {
                        "organization": "https://dev.azure.com/example",
                        "project": "Example Project",
                        "repository": "site-a",
                    }
                },
            },
            "site-gh": {
                "name": "site-gh",
                "path": "/tmp/site-gh",
                "public": False,
                "host": "github",
                "slug": "example-org/site-gh",
                "config": {"github": {"repo": "example-org/site-gh"}},
            },
            "site-git": {
                "name": "site-git",
                "path": "/tmp/site-git",
                "public": False,
                "host": "git",
                "config": {},
            },
        }
        return ctx

    def test_create_worktree_fetches_core_tags_for_site_workspace(self) -> None:
        ctx = self.make_ctx()
        events: list[tuple[str, object]] = []

        def fake_git(repo_path: str, *args: str, **_kwargs):
            events.append(("git", (repo_path, *args)))
            return ""

        def fake_ensure(repo: dict, ticket: dict, slug: str | None) -> dict:
            events.append(("ensure", repo["name"]))
            return {"repo": repo["name"], "path": f"/tmp/{repo['name']}/.claude/worktrees/factory-116"}

        with (
            mock.patch.object(factory, "git", side_effect=fake_git),
            mock.patch.object(factory, "ensure_one_worktree", side_effect=fake_ensure),
        ):
            factory.create_worktree(ctx, "116", slug="bump", repo_names=["site-a"])

        self.assertEqual(events, [
            ("git", (ctx.main, "fetch", "--quiet", "--tags", "origin")),
            ("ensure", "site-a"),
        ])

        events.clear()
        with (
            mock.patch.object(factory, "git", side_effect=fake_git),
            mock.patch.object(factory, "ensure_one_worktree", side_effect=fake_ensure),
        ):
            factory.create_worktree(ctx, "116", slug="core", repo_names=[factory.CORE])

        self.assertEqual(events, [("ensure", factory.CORE)])

    def test_ticket_state_lists_configured_site_workspaces(self) -> None:
        ctx = self.make_ctx()
        ticket_info = {
            "ticket": "116",
            "kind": "github",
            "id": 116,
            "title": "Test",
            "body": "",
            "state": "open",
            "closed": False,
            "labels": [factory.IN_PROGRESS],
            "assignees": ["bot"],
            "url": "https://github.com/ACE-Collective/ace-rs/issues/116",
            "comments": [],
        }
        with (
            mock.patch.object(factory, "read_ticket", return_value=ticket_info),
            mock.patch.object(factory, "gh_me", return_value="bot"),
            mock.patch.object(factory, "remote_branches", return_value=[]),
            mock.patch.object(factory, "list_ticket_prs", return_value=[]),
        ):
            state = factory.ticket_state(ctx, "116")
        self.assertEqual(state["site_workspaces"], ["site-a", "site-gh", "site-git"])

    def test_issue_create_ado_creates_task_tagged_backlog_and_repo(self) -> None:
        ctx = self.make_ctx()
        created = {
            "id": 4321,
            "_links": {"html": {"href": "https://dev.azure.com/example/Example%20Project/_workitems/edit/4321"}},
        }
        with mock.patch.object(factory, "az", return_value=created) as az_mock:
            res = factory.issue_create(
                ctx,
                "Update compose.yaml after ace-rs#120",
                "Line one.\n\nLine two.",
                ["upgrade"],
                repo_name="site-a",
            )
        self.assertEqual(res, {
            "issue": "https://dev.azure.com/example/Example%20Project/_workitems/edit/4321",
            "created": True,
            "repo": "site-a",
            "type": "Task",
        })
        args = az_mock.call_args[0]
        self.assertEqual(args[:3], ("boards", "work-item", "create"))
        self.assertIn("Task", args)
        self.assertIn("System.Tags=factory:backlog; site-a; upgrade", args)

    def test_issue_create_ado_dedupe_returns_existing_open_work_item(self) -> None:
        ctx = self.make_ctx()
        existing = [{"id": 9001, "fields": {"System.Title": "Follow up ace-rs#120", "System.State": "New"}}]
        with mock.patch.object(factory, "az", return_value=existing) as az_mock:
            res = factory.issue_create(
                ctx,
                "Update compose.yaml after ace-rs#120",
                "Details",
                [],
                repo_name="site-a",
                dedupe="https://github.com/ACE-Collective/ace-rs/pull/120",
            )
        az_mock.assert_called_once()
        self.assertEqual(az_mock.call_args[0][:2], ("boards", "query"))
        self.assertFalse(res["created"])
        self.assertEqual(res["existing"], "ado:9001")
        self.assertEqual(
            res["issue"],
            "https://dev.azure.com/example/Example%20Project/_workitems/edit/9001",
        )

    def test_issue_create_ado_rejects_factory_state_labels(self) -> None:
        ctx = self.make_ctx()
        with mock.patch.object(factory, "az") as az_mock:
            with self.assertRaises(factory.FactoryError) as err:
                factory.issue_create(ctx, "Title", "Body", [factory.READY], repo_name="site-a")
        self.assertIn(factory.READY, str(err.exception))
        az_mock.assert_not_called()

    def test_issue_create_github_site_creates_and_dedupes_without_public_denylist(self) -> None:
        ctx = self.make_ctx()
        with (
            mock.patch.object(factory, "publish_text") as publish_mock,
            mock.patch.object(
                factory,
                "gh",
                side_effect=["[]", "https://github.com/example-org/site-gh/issues/7\n"],
            ) as gh_mock,
        ):
            res = factory.issue_create(
                ctx,
                "Update site after ace-rs#120",
                "Details",
                ["upgrade"],
                repo_name="site-gh",
                dedupe="https://github.com/ACE-Collective/ace-rs/pull/120",
            )
        publish_mock.assert_not_called()
        self.assertEqual(res, {
            "issue": "https://github.com/example-org/site-gh/issues/7",
            "created": True,
            "repo": "site-gh",
        })
        self.assertEqual(gh_mock.call_count, 2)

        existing = __import__("json").dumps([
            {"number": 7, "title": "Update site after ace-rs#120", "url": "https://github.com/example-org/site-gh/issues/7"}
        ])
        with mock.patch.object(factory, "gh", return_value=existing) as gh_mock:
            res = factory.issue_create(
                ctx,
                "Update site after ace-rs#120",
                "Details",
                [],
                repo_name="site-gh",
                dedupe="https://github.com/ACE-Collective/ace-rs/pull/120",
            )
        gh_mock.assert_called_once()
        self.assertFalse(res["created"])
        self.assertEqual(res["existing"], "#7")

    def test_issue_create_rejects_type_on_github_factory_labels_and_missing_tracker(self) -> None:
        ctx = self.make_ctx()
        with self.assertRaises(factory.FactoryError):
            factory.issue_create(ctx, "Title", "Body", [], repo_name="ace-rs", work_item_type="Task")
        with self.assertRaises(factory.FactoryError):
            factory.issue_create(ctx, "Title", "Body", [], repo_name="site-gh", work_item_type="Task")
        with self.assertRaises(factory.FactoryError):
            factory.issue_create(ctx, "Title", "Body", [factory.READY], repo_name="site-gh")
        with self.assertRaises(factory.FactoryError):
            factory.issue_create(ctx, "Title", "Body", [], repo_name="site-git")
        with self.assertRaises(factory.FactoryError):
            factory.issue_create(ctx, "Title", "Body", [], repo_name="nope")

    def test_remove_worktree_supports_single_repo_and_discard(self) -> None:
        ctx = self.make_ctx()

        def fake_find(repo_path: str, name: str) -> str | None:
            return f"{repo_path}/.claude/worktrees/{name}"

        with self.assertRaises(factory.FactoryError):
            factory.remove_worktree(ctx, "116", discard=True)

        with (
            mock.patch.object(factory, "find_worktree", side_effect=fake_find),
            mock.patch.object(factory, "unpushed", return_value=["dirty"]) as unpushed_mock,
            mock.patch.object(factory, "git") as git_mock,
        ):
            res = factory.remove_worktree(ctx, "116", repo_name="site-a", discard=True)

        self.assertTrue(res["removed"])
        self.assertEqual(res["worktrees"], [{"repo": "site-a", "path": "/tmp/site-a/.claude/worktrees/factory-116"}])
        unpushed_mock.assert_not_called()
        git_mock.assert_called_once_with("/tmp/site-a", "worktree", "remove", "--force", "/tmp/site-a/.claude/worktrees/factory-116")

    def test_ado_work_item_comments_api_version_has_no_dotted_preview_suffix(self) -> None:
        ctx = self.make_ctx()
        repo = ctx.repos["site-a"]

        with mock.patch.object(factory, "az", return_value={"comments": []}) as az_mock:
            factory.ado_work_item_comments(repo, 42)
        read_args = az_mock.call_args.args
        self.assertEqual(read_args[read_args.index("--api-version") + 1], f"{factory.ADO_API}-preview")

        with mock.patch.object(factory, "az", return_value={}) as az_mock:
            factory.post_comment(ctx, "ado:42", "note", "hello", repo_name=None)
        post_args = az_mock.call_args.args
        self.assertEqual(post_args[post_args.index("--api-version") + 1], f"{factory.ADO_API}-preview")

    def test_ado_set_tags_uses_json_patch_replace_and_remove(self) -> None:
        ctx = self.make_ctx()
        repo = ctx.repos["site-a"]
        patches: list[tuple[tuple[str, ...], object]] = []

        def fake_az(*args: str):
            if args[:3] == ("boards", "work-item", "show"):
                return {"fields": {"System.Tags": "site-a; factory:in-progress; factory:ready"}}
            if args[:1] == ("rest",):
                body_arg = args[args.index("--body") + 1]
                self.assertTrue(body_arg.startswith("@"))
                with open(body_arg[1:]) as fp:
                    patches.append((args, __import__("json").load(fp)))
                return {}
            patches.append((args, None))
            return {}

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AZURE_DEVOPS_EXT_PAT", None)
            with mock.patch.object(factory, "az", side_effect=fake_az):
                factory.ado_set_tags(
                    repo,
                    42,
                    add={factory.NEEDS_HUMAN},
                    remove={factory.READY, factory.IN_PROGRESS},
                    unassign=True,
                )

        self.assertEqual(len(patches), 2)
        patch_args, patch_body = patches[0]
        self.assertEqual(patch_args[:3], ("rest", "--method", "patch"))
        self.assertIn(factory.ADO_AAD_RESOURCE, patch_args)
        self.assertIn("https://dev.azure.com/example/_apis/wit/workitems/42?api-version=7.1", patch_args)
        self.assertIn("Content-Type=application/json-patch+json", patch_args)
        self.assertEqual(patch_body, [{
            "op": "replace",
            "path": "/fields/System.Tags",
            "value": "factory:needs-human; site-a",
        }])
        assign_args, assign_body = patches[1]
        self.assertEqual(assign_args[:3], ("boards", "work-item", "update"))
        self.assertIn("--assigned-to", assign_args)
        self.assertIsNone(assign_body)

        patches.clear()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AZURE_DEVOPS_EXT_PAT", None)
            with mock.patch.object(factory, "az", side_effect=fake_az):
                factory.ado_set_tags(
                    repo,
                    42,
                    add=set(),
                    remove={"site-a", factory.IN_PROGRESS, factory.READY},
                )
        self.assertEqual(len(patches), 1)
        self.assertEqual(patches[0][1], [{"op": "remove", "path": "/fields/System.Tags"}])

        # PAT fallback uses urllib.request with Basic auth and converts transport errors to FactoryError.
        captured_reqs = []

        class _DummyResp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(req, timeout=None):
            captured_reqs.append((req, timeout))
            return _DummyResp()

        with (
            mock.patch.dict(os.environ, {"AZURE_DEVOPS_EXT_PAT": "secret-pat"}),
            mock.patch.object(factory.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            factory.ado_patch_work_item(repo, 42, [{"op": "replace", "path": "/fields/System.Tags", "value": "x"}])
        self.assertEqual(len(captured_reqs), 1)
        req, timeout = captured_reqs[0]
        self.assertEqual(req.get_method(), "PATCH")
        self.assertEqual(req.full_url, "https://dev.azure.com/example/_apis/wit/workitems/42?api-version=7.1")
        self.assertTrue(req.get_header("Authorization").startswith("Basic "))
        self.assertEqual(timeout, factory.TIMEOUT)

        with (
            mock.patch.dict(os.environ, {"AZURE_DEVOPS_EXT_PAT": "secret-pat"}),
            mock.patch.object(factory.urllib.request, "urlopen", side_effect=factory.urllib.error.URLError("down")),
        ):
            with self.assertRaises(factory.FactoryError):
                factory.ado_patch_work_item(repo, 42, [{"op": "remove", "path": "/fields/System.Tags"}])

    def test_ado_pr_threads_use_pull_request_threads_resource(self) -> None:
        ctx = self.make_ctx()
        repo = ctx.repos["site-a"]

        with mock.patch.object(factory, "az", return_value={"value": []}) as az_mock:
            factory.ado_pr_comments(repo, 99)
        read_args = az_mock.call_args.args
        self.assertEqual(read_args[read_args.index("--resource") + 1], "pullRequestThreads")

        with (
            mock.patch.object(factory, "find_pr", return_value={"id": 99, "url": "https://dev.azure.com/example/pr/99"}),
            mock.patch.object(factory, "az", return_value={}) as az_mock,
        ):
            factory.post_comment(ctx, "ado:42", "note", "hello", repo_name="site-a")
        post_args = az_mock.call_args.args
        self.assertEqual(post_args[post_args.index("--resource") + 1], "pullRequestThreads")


class StalePrTests(unittest.TestCase):
    def make_ctx(self) -> factory.Context:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {"ace-rs": {"name": "ace-rs", "path": "/tmp/ace-rs", "host": "github", "public": True}}
        return ctx

    def test_parse_factory_branch(self) -> None:
        self.assertEqual(factory.parse_factory_branch("factory/58-lock-order"), "58")
        self.assertEqual(factory.parse_factory_branch("factory/ado-42-widget"), "ado:42")
        self.assertIsNone(factory.parse_factory_branch("devex/something"))

    def test_stale_prs_reports_migration_and_content_conflicts_and_skips_draft_or_stopped(self) -> None:
        ctx = self.make_ctx()
        open_prs = [
            {"ticket": "40", "repo": "ace-rs", "id": 138, "title": "Task depth", "draft": False,
             "branch": "factory/40-task-depth", "head": "aaa", "url": "https://example/pr/138"},
            {"ticket": "58", "repo": "ace-rs", "id": 142, "title": "Lock root", "draft": False,
             "branch": "factory/58-lock-root", "head": "bbb", "url": "https://example/pr/142"},
            {"ticket": "59", "repo": "ace-rs", "id": 143, "title": "Draft PR", "draft": True,
             "branch": "factory/59-draft", "head": "ccc", "url": "https://example/pr/143"},
            {"ticket": "60", "repo": "ace-rs", "id": 144, "title": "Clean PR", "draft": False,
             "branch": "factory/60-clean", "head": "ddd", "url": "https://example/pr/144"},
            {"ticket": "61", "repo": "ace-rs", "id": 145, "title": "In progress", "draft": False,
             "branch": "factory/61-active", "head": "eee", "url": "https://example/pr/145"},
            {"ticket": "62", "repo": "ace-rs", "id": 146, "title": "Stopped", "draft": False,
             "branch": "factory/62-human", "head": "fff", "url": "https://example/pr/146"},
            {"ticket": "63", "repo": "ace-rs", "id": 147, "title": "Closed issue", "draft": False,
             "branch": "factory/63-closed", "head": "ggg", "url": "https://example/pr/147"},
        ]
        base_by_id = {
            138: {"base": "main", "behind": 1, "overlap": [], "conflicts": [],
                  "migration_conflicts": ["crates/ace-core/migrations/0113_task_depth.sql"], "rebase": True},
            142: {"base": "main", "behind": 2, "overlap": ["crates/ace-core/src/orchestrator.rs"],
                  "conflicts": ["crates/ace-core/src/orchestrator.rs"], "migration_conflicts": [], "rebase": True},
            144: {"base": "main", "behind": 1, "overlap": ["crates/ace-core/src/lib.rs"],
                  "conflicts": [], "migration_conflicts": [], "rebase": True},
            145: {"base": "main", "behind": 1, "overlap": [], "conflicts": ["a.rs"], "migration_conflicts": [], "rebase": True},
            146: {"base": "main", "behind": 1, "overlap": [], "conflicts": ["b.rs"], "migration_conflicts": [], "rebase": True},
            147: {"base": "main", "behind": 1, "overlap": [], "conflicts": ["c.rs"], "migration_conflicts": [], "rebase": True},
        }
        tickets = {
            "40": {"ticket": "40", "closed": False, "labels": []},
            "58": {"ticket": "58", "closed": False, "labels": [factory.READY]},
            "61": {"ticket": "61", "closed": False, "labels": [factory.IN_PROGRESS]},
            "62": {"ticket": "62", "closed": False, "labels": [factory.NEEDS_HUMAN]},
            "63": {"ticket": "63", "closed": True, "labels": []},
        }
        with (
            mock.patch.object(factory, "list_open_factory_prs", return_value=open_prs),
            mock.patch.object(factory, "pr_base_check", side_effect=lambda _repo, pr: base_by_id[pr["id"]]),
            mock.patch.object(ctx, "read", side_effect=lambda ref: dict(tickets[ref])),
            mock.patch.object(factory, "set_labels") as set_labels_mock,
        ):
            res = factory.stale_prs(ctx, requeue=False)

        self.assertEqual([item["ticket"] for item in res["needs_rebase"]], ["40", "58"])
        self.assertEqual(res["needs_rebase"][0]["migration_conflicts"], ["crates/ace-core/migrations/0113_task_depth.sql"])
        self.assertFalse(res["needs_rebase"][0]["labeled_ready"])
        self.assertTrue(res["needs_rebase"][1]["labeled_ready"])
        self.assertEqual(res["requeued"], [])
        set_labels_mock.assert_not_called()

    def test_stale_prs_requeue_adds_factory_ready_only_when_missing(self) -> None:
        ctx = self.make_ctx()
        open_prs = [
            {"ticket": "40", "repo": "ace-rs", "id": 138, "title": "Task depth", "draft": False,
             "branch": "factory/40-task-depth", "head": "aaa", "url": "https://example/pr/138"},
            {"ticket": "58", "repo": "ace-rs", "id": 142, "title": "Lock root", "draft": False,
             "branch": "factory/58-lock-root", "head": "bbb", "url": "https://example/pr/142"},
        ]
        base = {"base": "main", "behind": 1, "overlap": [], "conflicts": [],
                "migration_conflicts": ["crates/ace-core/migrations/0113_task_depth.sql"], "rebase": True}
        tickets = {
            "40": {"ticket": "40", "closed": False, "labels": []},
            "58": {"ticket": "58", "closed": False, "labels": [factory.READY]},
        }
        with (
            mock.patch.object(factory, "list_open_factory_prs", return_value=open_prs),
            mock.patch.object(factory, "pr_base_check", return_value=base),
            mock.patch.object(ctx, "read", side_effect=lambda ref: dict(tickets[ref])),
            mock.patch.object(factory, "set_labels") as set_labels_mock,
        ):
            res = factory.stale_prs(ctx, requeue=True)

        self.assertEqual(res["requeued"], ["40"])
        self.assertTrue(all(item["labeled_ready"] for item in res["needs_rebase"]))
        set_labels_mock.assert_called_once_with(ctx, "40", add={factory.READY}, remove=set())


class PrAssetTests(unittest.TestCase):
    PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    GIF_BYTES = b"GIF89a" + b"\x00" * 32

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_bytes(self, name: str, data: bytes) -> str:
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as fp:
            fp.write(data)
        return path

    def make_ctx(self) -> factory.Context:
        ctx = object.__new__(factory.Context)
        ctx.main = "/tmp/ace-rs"
        ctx.slug = "ACE-Collective/ace-rs"
        ctx.repos = {
            "ace-rs": {"name": "ace-rs", "path": "/tmp/ace-rs", "host": "github", "public": True},
            "site-a": {
                "name": "site-a",
                "path": "/tmp/site-a",
                "host": "azure_devops",
                "public": False,
                "config": {
                    "azure_devops": {
                        "organization": "https://dev.azure.com/example",
                        "project": "SecOps",
                        "repository": "site-a",
                    }
                },
            },
        }
        return ctx

    def test_github_upload_reuses_existing_pr_assets_release(self) -> None:
        ctx = self.make_ctx()
        png = self.write_bytes("Add Observable Form.png", self.PNG_BYTES)
        calls: list[tuple[str, ...]] = []
        staged_names: list[str] = []

        def fake_gh(_cwd: str, *args: str, **_kwargs):
            calls.append(args)
            if args[:2] == ("release", "view"):
                return '{"tagName":"pr-assets"}'
            if args[:2] == ("release", "upload"):
                staged_names.append(os.path.basename(args[3]))
                with open(args[3], "rb") as fp:
                    self.assertEqual(fp.read(), self.PNG_BYTES)
                return ""
            raise AssertionError(f"unexpected gh call: {args}")

        with (
            mock.patch.object(factory, "publish_text") as pub_mock,
            mock.patch.object(factory, "gh", side_effect=fake_gh),
        ):
            res = factory.pr_asset(ctx, "61", "ace-rs", png)

        pub_mock.assert_called_once()
        self.assertEqual(staged_names, ["ticket-61-add-observable-form.png"])
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][:3], ("release", "upload", factory.PR_ASSETS_TAG))
        self.assertIn("--clobber", calls[1])
        self.assertEqual(
            res["url"],
            "https://github.com/ACE-Collective/ace-rs/releases/download/pr-assets/ticket-61-add-observable-form.png",
        )
        self.assertEqual(res["markdown"], f"![add observable form]({res['url']})")
        self.assertEqual(res["bytes"], len(self.PNG_BYTES))

    def test_github_upload_creates_pr_assets_release_when_missing(self) -> None:
        ctx = self.make_ctx()
        png = self.write_bytes("graph.png", self.PNG_BYTES)
        calls: list[tuple[str, ...]] = []

        def fake_gh(_cwd: str, *args: str, **_kwargs):
            calls.append(args)
            if args[:2] == ("release", "view"):
                raise factory.FactoryError("gh release view failed (exit 1): release not found")
            if args[:2] == ("release", "create"):
                return "https://github.com/ACE-Collective/ace-rs/releases/tag/pr-assets"
            if args[:2] == ("release", "upload"):
                return ""
            raise AssertionError(f"unexpected gh call: {args}")

        with (
            mock.patch.object(factory, "publish_text"),
            mock.patch.object(factory, "base_branch", return_value="main"),
            mock.patch.object(factory, "gh", side_effect=fake_gh),
        ):
            res = factory.pr_asset(ctx, "53", "ace-rs", png, name="graph-after", alt="Graph after fix")

        self.assertEqual([c[:2] for c in calls], [("release", "view"), ("release", "create"), ("release", "upload")])
        self.assertIn("--prerelease", calls[1])
        self.assertIn("--latest=false", calls[1])
        self.assertIn("main", calls[1])
        self.assertEqual(res["name"], "ticket-53-graph-after.png")
        self.assertEqual(res["markdown"], f"![Graph after fix]({res['url']})")

    def test_github_upload_propagates_non_404_release_view_error(self) -> None:
        ctx = self.make_ctx()
        png = self.write_bytes("shot.png", self.PNG_BYTES)

        with (
            mock.patch.object(factory, "publish_text"),
            mock.patch.object(
                factory, "gh", side_effect=factory.FactoryError("gh release view failed (exit 1): HTTP 401 unauthorized")
            ) as gh_mock,
        ):
            with self.assertRaises(factory.FactoryError) as err:
                factory.pr_asset(ctx, "53", "ace-rs", png)
        self.assertIn("401", str(err.exception))
        self.assertEqual(gh_mock.call_count, 1)

    def test_github_upload_checks_public_text_on_name_and_alt(self) -> None:
        ctx = self.make_ctx()
        png = self.write_bytes("shot.png", self.PNG_BYTES)

        with (
            mock.patch.object(factory, "publish_text", side_effect=factory.FactoryError("public-text refused")) as pub_mock,
            mock.patch.object(factory, "gh") as gh_mock,
        ):
            with self.assertRaises(factory.FactoryError):
                factory.pr_asset(ctx, "53", "ace-rs", png, name="secret-site-shot")
        pub_mock.assert_called_once()
        gh_mock.assert_not_called()

    def test_rejects_invalid_extensions_magic_bytes_empty_and_oversized_files(self) -> None:
        ctx = self.make_ctx()
        svg = self.write_bytes("diagram.svg", b"<svg></svg>")
        fake_png = self.write_bytes("broken.png", b"<html>500</html>")
        empty_png = self.write_bytes("empty.png", b"")
        good_png = self.write_bytes("good.png", self.PNG_BYTES)

        for bad_path in (svg, fake_png, empty_png):
            with self.assertRaises(factory.FactoryError):
                factory.pr_asset(ctx, "61", "ace-rs", bad_path)

        with self.assertRaises(factory.FactoryError):
            factory.pr_asset(ctx, "61", "ace-rs", good_png, name="wrong.gif")

        with mock.patch.object(factory, "PR_ASSET_MAX_BYTES", 10):
            with self.assertRaises(factory.FactoryError):
                factory.pr_asset(ctx, "61", "ace-rs", good_png)

    def test_ado_upload_posts_pr_attachment_with_pat(self) -> None:
        ctx = self.make_ctx()
        gif = self.write_bytes("demo.gif", self.GIF_BYTES)
        captured: list[tuple[factory.urllib.request.Request, int]] = []

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self) -> bytes:
                return b'{"url":"https://dev.azure.com/example/SecOps/_apis/git/repositories/site-a/pullRequests/77/attachments/ticket-ado-42-demo.gif"}'

        def fake_urlopen(req, timeout=None):
            captured.append((req, timeout))
            return FakeResp()

        with (
            mock.patch.dict(os.environ, {"AZURE_DEVOPS_EXT_PAT": "secret-pat"}),
            mock.patch.object(factory, "find_pr", return_value={"id": 77, "url": "https://dev.azure.com/example/pr/77"}),
            mock.patch.object(factory.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            res = factory.pr_asset(ctx, "ado:42", "site-a", gif)

        self.assertEqual(len(captured), 1)
        req, timeout = captured[0]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(
            req.full_url,
            "https://dev.azure.com/example/SecOps/_apis/git/repositories/site-a/pullRequests/77/attachments/ticket-ado-42-demo.gif?api-version=7.1",
        )
        self.assertEqual(req.get_header("Content-type"), "application/octet-stream")
        self.assertEqual(req.data, self.GIF_BYTES)
        self.assertEqual(timeout, factory.TIMEOUT)
        self.assertEqual(res["name"], "ticket-ado-42-demo.gif")
        self.assertTrue(res["markdown"].startswith("![demo](https://dev.azure.com/"))


if __name__ == "__main__":
    unittest.main()
