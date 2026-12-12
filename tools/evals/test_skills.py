"""Mechanical grading tests. End-to-end trials live in test_evals.py."""

from pathlib import Path
import unittest

import grader


class ProseTests(unittest.TestCase):
    def test_rules_report_source_lines_outside_code(self):
        dirty = [
            ("Additionally, delve into this.", 7), ("The API surface", 26),
            ("## More About Tests", 17), ("Let me know if it works.", 20),
            ("- ✅ Tests pass", 18), ("## Tests 🚀", 18),
            ("one—two", 13), ("one–two", 13), ("“Hello”", 19), ("can’t", 19),
        ]
        lint = grader.check_unslop
        for text, rule in dirty:
            with self.subTest(text=text):
                hits = lint(f"```py\n{text}\n```\n{text}")
                self.assertEqual(hits, [{"line": 4, "rule": rule, "excerpt": text}])
                self.assertEqual(lint(f"Test `{text}`\n~~~\n{text}\n~~~"), [])
        self.assertEqual(lint("## Using PostgreSQL with SQLx and AWS Lambda\n"
                              "The test harness checks vectorized data.\n"
                              "## Check ``value `—` x`` here"), [])
        root = Path(__file__).resolve().parents[2]
        for path in (root / "docs/measurements/evals").glob("*.md"):
            self.assertFalse([hit for hit in lint(path.read_text()) if hit["rule"] == 17], path)


PR = """Fixes #42

## Site operators
Set the limit.

## Merge danger
- **Door:** two-way. Revert the change.
- **Blast radius:** The reader could skip a file.

## Testing
| Check | Scope | Result |
| --- | --- | --- |
| Unit tests | Reader | Pass |

**Not run:** End-to-end tests need a stack.
"""
ISSUE = "The reader skips a file.\n\n## Risks\n- **Medium.** A retry could repeat a write."
FIXTURES = Path(__file__).with_name("fixtures")


class GradeTests(unittest.TestCase):
    def check_outputs(self, case, good, bad):
        grade = grader.SKILL_GRADERS[case["kind"]]
        result = grade(case, good)
        self.assertTrue(result["passed"], result)
        for updates in bad:
            with self.subTest(updates=updates):
                self.assertFalse(grade(case, {**good, **updates})["passed"])

    def test_pr(self):
        case = {"kind": "pr_description", "_dir": FIXTURES / "pr-description-synthetic",
                "expected": {"door": "two-way", "target": "github", "fixes_issue": 42,
                             "requires_site_operators": True}}
        good = {"title": "Set a read limit", "body": PR, "door_label": "two-way door"}
        coded = PR.replace("Unit tests", "`cargo test`").replace("Reader", "`reader`")
        self.assertTrue(grader.grade_pr_description_case(case, {**good, "body": coded})["passed"])
        bad = [{"body": PR.replace(token, "")} for token in
               ("Fixes #42", "## Merge danger", "two-way", "## Site operators", "Blast radius",
                "## Testing", "**Not run:**", "| --- | --- | --- |", "| Unit tests | Reader | Pass |")]
        self.check_outputs(case, good, bad + [
            {"title": "AcmeCorp"}, {"body": PR + "Certainly!"}, {"door_label": "one-way door"},
            {"title": ""}, {"body": PR.replace("The reader could skip a file.", "")},
            {"body": PR.replace("## Site operators", "") + "\n## Site operators\nSet it."},
        ])
        case["expected"].update(target="ado", requires_site_operators=False)
        body = PR.replace("## Site operators\nSet the limit.", "")
        self.check_outputs(case, {**good, "body": body.ljust(4000)}, [{"body": PR}, {"body": body.ljust(4001)}])

    def test_issue(self):
        case = {"kind": "issue_authoring", "_dir": FIXTURES / "issue-authoring-synthetic",
                "input": {"allowed_labels": ["bug", "tests", "factory:ready"]},
                "expected": {"target": "github", "required_labels": ["bug"]}}
        good = {"title": "Fix the reader", "body": ISSUE, "labels": ["bug", "tests"]}
        no_risk = "## Risks\n- **None.** This only changes a comment."
        self.assertTrue(grader.grade_issue_authoring_case(case, {**good, "body": no_risk})["passed"])
        bad = [{"title": title} for title in ("", "feat: read", "Fix(core): read", "Fix The Reader", "fix the reader",
                                             "Fix AcmeCorp", "Certainly!")]
        bad += [{"labels": labels} for labels in ([], ["bug", "other"], ["bug", "factory:ready"])]
        bad += [{"body": "## Risks\n" + risk} for risk in
                ("None", "- **Low.**", "- Unrated.", "- **Medium.** None", "- **High.** Failure.\n- None")]
        self.check_outputs(case, good, bad + [{"body": "Missing risks"}])

    def test_rewrite(self):
        case = {"kind": "unslop", "input": {"draft": "Certainly! Keep 8 MiB."},
                "expected": {"must_contain": ["8 MiB"], "must_not_contain": ["lose"]}}
        self.check_outputs(case, {"rewritten": "Keep 8 MiB."}, [{"rewritten": text} for text in
            ("", "8 MB", "lose 8 MiB", "8 MiB—", "8 MiB" + "." * 17)])

    def test_backlog(self):
        case = {"kind": "backlog_triage", "_dir": FIXTURES / "backlog-triage-synthetic",
                "expected": {"decisions": {"A": {"duplicate": "#1"}, "B": {"tracker": "ace-rs", "rewrite": True}}}}
        duplicate = {"id": "A", "duplicate": "#1", "tracker": None, "title": None, "body": None}
        new = {"id": "B", "duplicate": None, "tracker": "ace-rs", "title": "Fix a reader", "body": ISSUE}
        bad = [[duplicate], [new, new], [new, duplicate, duplicate], [new, dict(duplicate, id="C")],
               [new, dict(duplicate, duplicate=None)], [new, dict(duplicate, duplicate="#2")]]
        bad.extend([duplicate, {**new, **changes}] for changes in (
            {"tracker": "wrong"}, {"duplicate": "#1"}, {"title": ""}, {"body": ""}, {"body": "No risks"},
            {"title": "AcmeCorp"}, {"body": ISSUE + "—"}))
        self.check_outputs(case, {"decisions": [new, duplicate]}, [{"decisions": items} for items in bad])
