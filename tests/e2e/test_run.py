#!/usr/bin/env python3
"""Unit tests for tests/e2e/run's AWS Emulator SQS work-queue drain around core restarts."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

E2E_DIR = Path(__file__).resolve().parent
RUN_PATH = E2E_DIR / "run"


def load_e2e_run():
    loader = importlib.machinery.SourceFileLoader("ace_e2e_run", str(RUN_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


e2e = load_e2e_run()


class FakeClock:
    """Deterministic clock and sleeper so poll-loop tests run without waiting."""

    def __init__(self, start: float = 100.0) -> None:
        self.current = start
        self.sleeps: list[float] = []

    def now(self) -> float:
        return self.current

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.current += seconds


class FakeSqsEnvironment:
    """Models AWS Emulator SQS queues, a worker acknowledging late duplicates while core is up,
    and DLQ routing if core is restarted while messages remain in work queues."""

    def __init__(self, work_queues: list[str]) -> None:
        self.queues: dict[str, dict[str, int]] = {}
        self.dlqs: dict[str, dict[str, int]] = {}
        for name in work_queues:
            self.queues[name] = {"visible": 0, "in_flight": 0, "delayed": 0}
            self.dlqs[f"{name}-dlq"] = {"visible": 0, "in_flight": 0, "delayed": 0}
        self.restarts: list[tuple[str, tuple[str, ...]]] = []
        self.get_attr_urls: list[str] = []

    def url(self, name: str) -> str:
        return f"http://aws:4566/000000000000/{name}"

    def name_of(self, url: str) -> str:
        return url.rstrip("/").rsplit("/", 1)[-1]

    def advance_worker_tick(self) -> None:
        """Simulates one delivery step while core is reachable: delayed -> visible -> in_flight -> ack."""
        for counts in self.queues.values():
            if counts["in_flight"] > 0:
                counts["in_flight"] -= 1
            elif counts["visible"] > 0:
                counts["visible"] -= 1
                counts["in_flight"] += 1
            elif counts["delayed"] > 0:
                counts["delayed"] -= 1
                counts["visible"] += 1

    def sqs_request(self, action: str, payload: dict) -> dict:
        if action == "ListQueues":
            all_names = [*self.queues.keys(), *self.dlqs.keys()]
            return {"QueueUrls": [self.url(n) for n in all_names]}
        if action == "GetQueueAttributes":
            url = payload["QueueUrl"]
            self.get_attr_urls.append(url)
            name = self.name_of(url)
            counts = self.queues.get(name) or self.dlqs.get(name)
            assert counts is not None, f"unknown queue {url}"
            all_attrs = {
                "ApproximateNumberOfMessages": str(counts["visible"]),
                "ApproximateNumberOfMessagesNotVisible": str(counts["in_flight"]),
                "ApproximateNumberOfMessagesDelayed": str(counts["delayed"]),
            }
            requested = payload.get("AttributeNames", [])
            return {"Attributes": {k: all_attrs[k] for k in requested if k in all_attrs}}
        raise AssertionError(f"unexpected SQS action {action} (must never purge or delete messages)")

    def compose(self, *args, check=True, capture=False, exit_code=False):
        if args[:2] == ("up", "-d") and "--force-recreate" in args:
            # Restarting core while any work queue still holds a message makes the worker fail
            # claim_task against core:8080, exhaust maxReceiveCount=3, and move it to the DLQ.
            for name, counts in self.queues.items():
                stranded = counts["visible"] + counts["in_flight"] + counts["delayed"]
                if stranded:
                    self.dlqs[f"{name}-dlq"]["visible"] += stranded
                    counts["visible"] = 0
                    counts["in_flight"] = 0
                    counts["delayed"] = 0
            self.restarts.append((e2e.ENV[e2e.PREFIX + "SITE"], args))
            return ""
        if args[:3] == ("exec", "-T", "sandbox"):
            return "PATH=/usr/bin\n"
        if args[:3] == ("logs", "--no-color", "scheduler"):
            return "scheduler ready\n"
        raise AssertionError(f"unexpected compose call: {args!r}")


class UseSiteDrainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.orig_site_env = e2e.ENV.get(e2e.PREFIX + "SITE")
        self.orig_work = e2e.WORK
        self.orig_site = e2e.SITE
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self) -> None:
        if self.orig_site_env is None:
            e2e.ENV.pop(e2e.PREFIX + "SITE", None)
        else:
            e2e.ENV[e2e.PREFIX + "SITE"] = self.orig_site_env
        e2e.WORK = self.orig_work
        e2e.SITE = self.orig_site
        self.tmp.cleanup()

    def _make_site_dir(self) -> Path:
        site = self.tmp_path / "site"
        site.mkdir(parents=True, exist_ok=True)
        (site / "overlay.yaml").write_text(
            "analysis_cache:\n  enabled: false\nmodules:\n  site_tagger:\n    settings:\n      x: 1\n"
        )
        return site

    def test_late_duplicate_during_cache_switches_stays_out_of_dlq(self) -> None:
        """Both overlay switches in check_cache wait for late duplicates to be acknowledged before
        restarting core, keeping dead-letter queues empty through the final AWS stack check."""
        site = self._make_site_dir()
        e2e.SITE = site
        e2e.WORK = self.tmp_path / "work"
        e2e.WORK.mkdir(parents=True, exist_ok=True)
        e2e.ENV[e2e.PREFIX + "SITE"] = str(site)

        env = FakeSqsEnvironment(["ace-rs-parsers", "ace-rs-lookups"])
        clock = FakeClock()

        def sleep_and_advance(seconds: float) -> None:
            clock.sleep(seconds)
            env.advance_worker_tick()

        run_calls = 0

        def fake_run_samples(paths):
            nonlocal run_calls
            run_calls += 1
            if run_calls == 1:
                # After the control run, a late duplicate for a completed parser task is still
                # delayed in ace-rs-parsers right as check_cache switches overlays.
                env.queues["ace-rs-parsers"]["delayed"] = 1
            return [(p, f"root-{run_calls}-{i}", '{"observables": {}}') for i, p in enumerate(paths)]

        def fake_check_phishkit_cache(expect):
            # Before restoring the original overlay in finally, a late lookup duplicate is in flight.
            env.queues["ace-rs-lookups"]["in_flight"] = 1

        sample_work = {
            (e2e.CACHE_SAMPLES[0], m, f"obs:{m}"): (False, False, f"val:{m}")
            for m in e2e.CACHED_MODULES
        }
        warm_work = {
            (e2e.CACHE_SAMPLES[0], m, f"obs:{m}"): (False, True, f"val:{m}")
            for m in e2e.CACHED_MODULES
        }
        work_calls = 0

        def fake_cacheable_work(_roots):
            nonlocal work_calls
            work_calls += 1
            return sample_work if work_calls == 1 else warm_work

        def fake_sql(query: str):
            if "SELECT count(*) FROM cache.results" in query:
                return [["5"]]
            if "FROM queue.tasks t JOIN analysis.results r" in query:
                return [["1"]]
            return []

        failures: list[str] = []
        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=env.sqs_request),
            mock.patch.object(e2e, "compose", side_effect=env.compose),
            mock.patch.object(e2e, "sql", side_effect=fake_sql),
            mock.patch.object(e2e, "run_samples", side_effect=fake_run_samples),
            mock.patch.object(e2e, "cacheable_work", side_effect=fake_cacheable_work),
            mock.patch.object(e2e, "check_phishkit_cache", side_effect=fake_check_phishkit_cache),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=sleep_and_advance),
            mock.patch.object(e2e, "log"),
        ):
            e2e.check_cache(failures)
            e2e.check_aws_stack(failures)

        self.assertEqual(failures, [])
        self.assertEqual(len(env.restarts), 2)
        self.assertEqual(env.restarts[0][0], str(e2e.WORK / "site-cache"))
        self.assertEqual(env.restarts[1][0], str(site))
        self.assertEqual(env.dlqs["ace-rs-parsers-dlq"]["visible"], 0)
        self.assertEqual(env.dlqs["ace-rs-lookups-dlq"]["visible"], 0)

    def test_transient_zero_resets_consecutive_empty_streak(self) -> None:
        """Brief zero observations shorter than the consecutive-quiet threshold do not trigger a
        premature core restart when a message appears in transit."""
        env = FakeSqsEnvironment(["ace-rs-parsers"])
        clock = FakeClock()
        # Two empty observations, then an in-flight message appears, then three empty observations.
        sequence = [
            {"visible": 0, "in_flight": 0, "delayed": 0},
            {"visible": 0, "in_flight": 0, "delayed": 0},
            {"visible": 0, "in_flight": 1, "delayed": 0},
            {"visible": 0, "in_flight": 0, "delayed": 0},
            {"visible": 0, "in_flight": 0, "delayed": 0},
            {"visible": 0, "in_flight": 0, "delayed": 0},
        ]
        polls = 0

        def sqs_request(action: str, payload: dict) -> dict:
            nonlocal polls
            if action == "ListQueues":
                return {"QueueUrls": [env.url("ace-rs-parsers"), env.url("ace-rs-parsers-dlq")]}
            if action == "GetQueueAttributes":
                counts = sequence[min(polls, len(sequence) - 1)]
                polls += 1
                return {
                    "Attributes": {
                        "ApproximateNumberOfMessages": str(counts["visible"]),
                        "ApproximateNumberOfMessagesNotVisible": str(counts["in_flight"]),
                        "ApproximateNumberOfMessagesDelayed": str(counts["delayed"]),
                    }
                }
            raise AssertionError(f"unexpected SQS action {action}")

        restarted_at_poll: list[int] = []

        def fake_compose(*args, **kwargs):
            restarted_at_poll.append(polls)
            return ""

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=sqs_request),
            mock.patch.object(e2e, "compose", side_effect=fake_compose),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            e2e.use_site(self.tmp_path / "next-site")

        self.assertEqual(restarted_at_poll, [6])

    def test_visible_in_flight_and_delayed_counts_each_delay_restart(self) -> None:
        """Visible, in-flight and delayed counts each independently prevent restarting the core
        until drained."""
        for count_kind in ("visible", "in_flight", "delayed"):
            with self.subTest(count=count_kind):
                env = FakeSqsEnvironment(["ace-rs-parsers"])
                clock = FakeClock()
                first_poll = {"visible": 0, "in_flight": 0, "delayed": 0}
                first_poll[count_kind] = 1
                sequence = [
                    first_poll,
                    {"visible": 0, "in_flight": 0, "delayed": 0},
                    {"visible": 0, "in_flight": 0, "delayed": 0},
                    {"visible": 0, "in_flight": 0, "delayed": 0},
                ]
                polls = 0
                requested_attrs: list[list[str]] = []

                def sqs_request(action: str, payload: dict) -> dict:
                    nonlocal polls
                    if action == "ListQueues":
                        return {"QueueUrls": [env.url("ace-rs-parsers")]}
                    if action == "GetQueueAttributes":
                        requested_attrs.append(list(payload["AttributeNames"]))
                        counts = sequence[min(polls, len(sequence) - 1)]
                        polls += 1
                        return {
                            "Attributes": {
                                "ApproximateNumberOfMessages": str(counts["visible"]),
                                "ApproximateNumberOfMessagesNotVisible": str(counts["in_flight"]),
                                "ApproximateNumberOfMessagesDelayed": str(counts["delayed"]),
                            }
                        }
                    raise AssertionError(f"unexpected SQS action {action}")

                restarted_at_poll: list[int] = []

                with (
                    mock.patch.object(e2e, "is_aws_stack", return_value=True),
                    mock.patch.object(e2e, "core_service", return_value="core"),
                    mock.patch.object(e2e, "aws_sqs_request", side_effect=sqs_request),
                    mock.patch.object(
                        e2e,
                        "compose",
                        side_effect=lambda *a, **kw: restarted_at_poll.append(polls) or "",
                    ),
                    mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
                    mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
                    mock.patch.object(e2e, "log"),
                ):
                    e2e.use_site(self.tmp_path / "next-site")

                self.assertEqual(restarted_at_poll, [4])
                for attrs in requested_attrs:
                    self.assertEqual(
                        set(attrs),
                        {
                            "ApproximateNumberOfMessages",
                            "ApproximateNumberOfMessagesNotVisible",
                            "ApproximateNumberOfMessagesDelayed",
                        },
                    )

    def test_busy_queue_timeout_fails_before_restarting_and_reports_counts(self) -> None:
        """A work queue that never drains fails before restarting core and reports the busy queues
        and their visible, in-flight and delayed counts."""
        env = FakeSqsEnvironment(["ace-rs-parsers", "ace-rs-lookups"])
        env.queues["ace-rs-parsers"] = {"visible": 2, "in_flight": 1, "delayed": 3}
        clock = FakeClock()
        original_site = "/original/site"
        e2e.ENV[e2e.PREFIX + "SITE"] = original_site
        compose_mock = mock.Mock()

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=env.sqs_request),
            mock.patch.object(e2e, "compose", compose_mock),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            with self.assertRaises(SystemExit) as ctx:
                e2e.use_site(self.tmp_path / "next-site")

        message = str(ctx.exception)
        self.assertIn("timed out", message)
        self.assertIn("ace-rs-parsers", message)
        self.assertIn("visible=2", message)
        self.assertIn("in_flight=1", message)
        self.assertIn("delayed=3", message)
        self.assertNotIn("ace-rs-lookups", message)
        compose_mock.assert_not_called()
        self.assertEqual(e2e.ENV[e2e.PREFIX + "SITE"], original_site)

    def test_failed_attribute_lookup_fails_before_restarting(self) -> None:
        """Errors, malformed ListQueues responses, repeated pagination tokens, missing attribute
        maps, missing count fields, and invalid count values fail before restarting core with an
        actionable error."""
        queue_url = "http://aws:4566/000000000000/ace-rs-parsers"
        repeated_token_calls = 0

        def repeated_next_token(_action: str, _payload: dict) -> dict:
            nonlocal repeated_token_calls
            repeated_token_calls += 1
            if repeated_token_calls > 2:
                raise AssertionError("pagination loop exceeded 2 pages")
            return {"QueueUrls": [queue_url], "NextToken": "page-loop"}

        cases = [
            (
                "http-error",
                lambda action, _p: (
                    {"QueueUrls": [queue_url]}
                    if action == "ListQueues"
                    else (_ for _ in ()).throw(SystemExit("e2e: AWS Emulator SQS GetQueueAttributes answered 500: b'boom'"))
                ),
                ("ace-rs-parsers", "500"),
            ),
            (
                "missing-attributes-map",
                lambda action, _p: {"QueueUrls": [queue_url]} if action == "ListQueues" else {},
                ("ace-rs-parsers", "Attributes"),
            ),
            (
                "missing-delayed-count",
                lambda action, _p: (
                    {"QueueUrls": [queue_url]}
                    if action == "ListQueues"
                    else {
                        "Attributes": {
                            "ApproximateNumberOfMessages": "0",
                            "ApproximateNumberOfMessagesNotVisible": "0",
                        }
                    }
                ),
                ("ace-rs-parsers", "ApproximateNumberOfMessagesDelayed"),
            ),
            (
                "non-integer-count",
                lambda action, _p: (
                    {"QueueUrls": [queue_url]}
                    if action == "ListQueues"
                    else {
                        "Attributes": {
                            "ApproximateNumberOfMessages": "NaN",
                            "ApproximateNumberOfMessagesNotVisible": "0",
                            "ApproximateNumberOfMessagesDelayed": "0",
                        }
                    }
                ),
                ("ace-rs-parsers", "ApproximateNumberOfMessages"),
            ),
            (
                "negative-count",
                lambda action, _p: (
                    {"QueueUrls": [queue_url]}
                    if action == "ListQueues"
                    else {
                        "Attributes": {
                            "ApproximateNumberOfMessages": "0",
                            "ApproximateNumberOfMessagesNotVisible": "-1",
                            "ApproximateNumberOfMessagesDelayed": "0",
                        }
                    }
                ),
                ("ace-rs-parsers", "negative", "ApproximateNumberOfMessagesNotVisible"),
            ),
            (
                "connection-error",
                lambda action, _p: (
                    {"QueueUrls": [queue_url]}
                    if action == "ListQueues"
                    else (_ for _ in ()).throw(ConnectionRefusedError("aws emulator refused"))
                ),
                ("ace-rs-parsers", "aws emulator refused"),
            ),
            (
                "list-queues-error",
                lambda _a, _p: (_ for _ in ()).throw(SystemExit("e2e: AWS Emulator SQS ListQueues answered 503: b'down'")),
                ("list SQS queues", "503"),
            ),
            (
                "no-work-queues-listed",
                lambda _a, _p: {"QueueUrls": ["http://aws:4566/000000000000/ace-rs-parsers-dlq"]},
                ("no SQS work queues",),
            ),
            (
                "list-queues-non-dict",
                lambda _a, _p: ["not-a-dict"],
                ("ListQueues", "unexpected response"),
            ),
            (
                "list-queues-non-list-urls",
                lambda _a, _p: {"QueueUrls": None},
                ("ListQueues", "invalid QueueUrls"),
            ),
            (
                "list-queues-repeated-next-token",
                repeated_next_token,
                ("ListQueues", "repeated NextToken", "page-loop"),
            ),
        ]

        for label, handler, expected_fragments in cases:
            with self.subTest(case=label):
                original_site = "/original/site"
                e2e.ENV[e2e.PREFIX + "SITE"] = original_site
                compose_mock = mock.Mock()
                with (
                    mock.patch.object(e2e, "is_aws_stack", return_value=True),
                    mock.patch.object(e2e, "core_service", return_value="core"),
                    mock.patch.object(e2e, "aws_sqs_request", side_effect=handler),
                    mock.patch.object(e2e, "compose", compose_mock),
                    mock.patch.object(e2e, "log"),
                ):
                    with self.assertRaises(SystemExit) as ctx:
                        e2e.use_site(self.tmp_path / "next-site")
                message = str(ctx.exception)
                for fragment in expected_fragments:
                    self.assertIn(fragment, message)
                compose_mock.assert_not_called()
                self.assertEqual(e2e.ENV[e2e.PREFIX + "SITE"], original_site)

    def test_preexisting_dlq_message_excluded_from_drain_and_fails_final_check(self) -> None:
        """A message already in a dead-letter queue does not block use_site, is never purged, and
        still fails check_aws_stack's final dead-letter check."""
        env = FakeSqsEnvironment(["ace-rs-parsers", "ace-rs-lookups"])
        env.dlqs["ace-rs-parsers-dlq"]["visible"] = 1
        clock = FakeClock()
        next_site = self.tmp_path / "next-site"

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=env.sqs_request),
            mock.patch.object(e2e, "compose", side_effect=env.compose),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            e2e.use_site(next_site)
            drain_urls = list(env.get_attr_urls)
            failures: list[str] = []
            e2e.check_aws_stack(failures)

        self.assertEqual(len(env.restarts), 1)
        self.assertTrue(drain_urls)
        self.assertFalse(any(u.endswith("-dlq") for u in drain_urls))
        self.assertEqual(env.dlqs["ace-rs-parsers-dlq"]["visible"], 1)
        self.assertEqual(len(failures), 1)
        self.assertIn("ace-rs-parsers-dlq", failures[0])

    def test_timeout_before_consecutive_quiet_checks_reports_last_busy(self) -> None:
        """If the deadline expires after a single empty poll following busy activity, use_site still
        fails before restarting and reports the incomplete quiet streak and last busy queue."""
        queue_url = "http://aws:4566/000000000000/ace-rs-parsers"
        clock = FakeClock()
        polls = 0

        def sqs_request(action: str, _payload: dict) -> dict:
            nonlocal polls
            if action == "ListQueues":
                return {"QueueUrls": [queue_url]}
            polls += 1
            busy_now = polls == 1
            return {
                "Attributes": {
                    "ApproximateNumberOfMessages": "0",
                    "ApproximateNumberOfMessagesNotVisible": "1" if busy_now else "0",
                    "ApproximateNumberOfMessagesDelayed": "0",
                }
            }

        compose_mock = mock.Mock()
        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=sqs_request),
            mock.patch.object(e2e, "compose", compose_mock),
            mock.patch.object(e2e, "SQS_DRAIN_TIMEOUT", 0.25),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            with self.assertRaises(SystemExit) as ctx:
                e2e.use_site(self.tmp_path / "next-site")

        message = str(ctx.exception)
        self.assertIn("timed out", message)
        self.assertIn("only 1 of 3 consecutive empty observations", message)
        self.assertIn("ace-rs-parsers (visible=0, in_flight=1, delayed=0)", message)
        compose_mock.assert_not_called()

    def test_list_queues_pagination_discovers_all_work_queues(self) -> None:
        """Paginated ListQueues responses are followed so every work queue is drained."""
        seen_urls: list[str] = []
        clock = FakeClock()

        def sqs_request(action: str, payload: dict) -> dict:
            if action == "ListQueues":
                if payload.get("NextToken") == "page-2":
                    return {
                        "QueueUrls": [
                            "http://aws:4566/000000000000/ace-rs-lookups",
                            "http://aws:4566/000000000000/ace-rs-lookups-dlq",
                        ]
                    }
                return {
                    "QueueUrls": [
                        "http://aws:4566/000000000000/ace-rs-parsers",
                        "http://aws:4566/000000000000/ace-rs-parsers-dlq",
                    ],
                    "NextToken": "page-2",
                }
            if action == "GetQueueAttributes":
                seen_urls.append(payload["QueueUrl"])
                return {
                    "Attributes": {
                        "ApproximateNumberOfMessages": "0",
                        "ApproximateNumberOfMessagesNotVisible": "0",
                        "ApproximateNumberOfMessagesDelayed": "0",
                    }
                }
            raise AssertionError(f"unexpected SQS action {action}")

        compose_mock = mock.Mock()
        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=sqs_request),
            mock.patch.object(e2e, "compose", compose_mock),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            e2e.use_site(self.tmp_path / "next-site")

        self.assertEqual(
            set(seen_urls),
            {
                "http://aws:4566/000000000000/ace-rs-parsers",
                "http://aws:4566/000000000000/ace-rs-lookups",
            },
        )
        compose_mock.assert_called_once()

    def test_non_aws_stack_skips_sqs_drain(self) -> None:
        """Non-AWS stacks restart ace directly without querying SQS."""
        sqs_mock = mock.Mock()
        compose_mock = mock.Mock()
        next_site = self.tmp_path / "next-site"

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=False),
            mock.patch.object(e2e, "core_service", return_value="ace"),
            mock.patch.object(e2e, "aws_sqs_request", sqs_mock),
            mock.patch.object(e2e, "compose", compose_mock),
        ):
            e2e.use_site(next_site)

        sqs_mock.assert_not_called()
        self.assertEqual(e2e.ENV[e2e.PREFIX + "SITE"], str(next_site))
        compose_mock.assert_called_once_with(
            "up", "-d", "--wait", "--no-deps", "--force-recreate", "ace"
        )

    def test_check_cache_finally_preserves_try_error_without_draining_busy_queues(self) -> None:
        """If check_cache aborts in its try block while SQS queues are still busy, finally
        restores the original overlay without waiting for SQS to drain and preserves the original
        SystemExit."""
        site = self._make_site_dir()
        e2e.SITE = site
        e2e.WORK = self.tmp_path / "work"
        e2e.WORK.mkdir(parents=True, exist_ok=True)
        e2e.ENV[e2e.PREFIX + "SITE"] = str(site)

        env = FakeSqsEnvironment(["ace-rs-parsers"])
        clock = FakeClock()
        run_calls = 0
        sqs_calls_after_abort = 0
        aborted = False

        def sqs_request(action: str, payload: dict) -> dict:
            nonlocal sqs_calls_after_abort
            if aborted:
                sqs_calls_after_abort += 1
            return env.sqs_request(action, payload)

        def fake_run_samples(paths):
            nonlocal run_calls, aborted
            run_calls += 1
            if run_calls == 2:
                env.queues["ace-rs-parsers"]["visible"] = 2
                aborted = True
                raise SystemExit("e2e: sample root timed out")
            return [(p, f"root-{run_calls}-{i}", '{"observables": {}}') for i, p in enumerate(paths)]

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=sqs_request),
            mock.patch.object(e2e, "compose", side_effect=env.compose),
            mock.patch.object(e2e, "sql", return_value=[]),
            mock.patch.object(e2e, "run_samples", side_effect=fake_run_samples),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            with self.assertRaises(SystemExit) as ctx:
                e2e.check_cache([])

        self.assertEqual(str(ctx.exception), "e2e: sample root timed out")
        self.assertEqual(sqs_calls_after_abort, 0)
        self.assertEqual(len(env.restarts), 2)
        self.assertEqual(env.restarts[1][0], str(site))
        self.assertEqual(e2e.ENV[e2e.PREFIX + "SITE"], str(site))

    def test_check_cache_finally_logs_restore_error_and_preserves_try_error(self) -> None:
        """If restoring the original site fails while unwinding an error from check_cache's try
        block, the restore failure is logged and the original exception still propagates."""
        site = self._make_site_dir()
        e2e.SITE = site
        e2e.WORK = self.tmp_path / "work"
        e2e.WORK.mkdir(parents=True, exist_ok=True)
        e2e.ENV[e2e.PREFIX + "SITE"] = str(site)

        env = FakeSqsEnvironment(["ace-rs-parsers"])
        clock = FakeClock()
        run_calls = 0
        compose_calls = 0
        log_messages: list[str] = []

        def fake_compose(*args, **kwargs):
            nonlocal compose_calls
            compose_calls += 1
            if compose_calls == 2:
                raise SystemExit("e2e: docker compose up failed (1)")
            return env.compose(*args, **kwargs)

        def fake_run_samples(paths):
            nonlocal run_calls
            run_calls += 1
            if run_calls == 2:
                raise SystemExit("e2e: sample root timed out")
            return [(p, f"root-{run_calls}-{i}", '{"observables": {}}') for i, p in enumerate(paths)]

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=env.sqs_request),
            mock.patch.object(e2e, "compose", side_effect=fake_compose),
            mock.patch.object(e2e, "sql", return_value=[]),
            mock.patch.object(e2e, "run_samples", side_effect=fake_run_samples),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log", side_effect=log_messages.append),
        ):
            with self.assertRaises(SystemExit) as ctx:
                e2e.check_cache([])

        self.assertEqual(str(ctx.exception), "e2e: sample root timed out")
        self.assertEqual(compose_calls, 2)
        self.assertTrue(
            any("docker compose up failed (1)" in msg for msg in log_messages),
            f"expected restore error in logs, got {log_messages!r}",
        )

    def test_check_cache_normal_restore_drain_failure_raises_system_exit(self) -> None:
        """When check_cache's try block succeeds, a drain failure during the finally restore still
        raises SystemExit before restarting core."""
        site = self._make_site_dir()
        e2e.SITE = site
        e2e.WORK = self.tmp_path / "work"
        e2e.WORK.mkdir(parents=True, exist_ok=True)
        e2e.ENV[e2e.PREFIX + "SITE"] = str(site)

        env = FakeSqsEnvironment(["ace-rs-parsers"])
        clock = FakeClock()
        run_calls = 0

        def fake_run_samples(paths):
            nonlocal run_calls
            run_calls += 1
            return [(p, f"root-{run_calls}-{i}", '{"observables": {}}') for i, p in enumerate(paths)]

        sample_work = {
            (e2e.CACHE_SAMPLES[0], m, f"obs:{m}"): (False, False, f"val:{m}")
            for m in e2e.CACHED_MODULES
        }
        warm_work = {
            (e2e.CACHE_SAMPLES[0], m, f"obs:{m}"): (False, True, f"val:{m}")
            for m in e2e.CACHED_MODULES
        }
        work_calls = 0

        def fake_cacheable_work(_roots):
            nonlocal work_calls
            work_calls += 1
            return sample_work if work_calls == 1 else warm_work

        def fake_sql(query: str):
            if "SELECT count(*) FROM cache.results" in query:
                return [["5"]]
            if "FROM queue.tasks t JOIN analysis.results r" in query:
                return [["1"]]
            return []

        def fake_check_phishkit_cache(_expect):
            # Queue stays busy forever so the normal-path restore drain times out.
            env.queues["ace-rs-parsers"]["delayed"] = 1

        with (
            mock.patch.object(e2e, "is_aws_stack", return_value=True),
            mock.patch.object(e2e, "core_service", return_value="core"),
            mock.patch.object(e2e, "aws_sqs_request", side_effect=env.sqs_request),
            mock.patch.object(e2e, "compose", side_effect=env.compose),
            mock.patch.object(e2e, "sql", side_effect=fake_sql),
            mock.patch.object(e2e, "run_samples", side_effect=fake_run_samples),
            mock.patch.object(e2e, "cacheable_work", side_effect=fake_cacheable_work),
            mock.patch.object(e2e, "check_phishkit_cache", side_effect=fake_check_phishkit_cache),
            mock.patch.object(e2e.time, "monotonic", side_effect=clock.now),
            mock.patch.object(e2e.time, "sleep", side_effect=clock.sleep),
            mock.patch.object(e2e, "log"),
        ):
            with self.assertRaises(SystemExit) as ctx:
                e2e.check_cache([])

        message = str(ctx.exception)
        self.assertIn("timed out", message)
        self.assertIn("ace-rs-parsers", message)
        self.assertEqual(len(env.restarts), 1)
        self.assertEqual(e2e.ENV[e2e.PREFIX + "SITE"], str(e2e.WORK / "site-cache"))


if __name__ == "__main__":
    unittest.main()
