#!/usr/bin/env python3
"""Hybrid grader for /ace-review and verifier eval trials.

Grades verifier verdicts, keep-vs-reject agreement, review verdicts, door labels,
and clean-diff zero-blocker checks deterministically. Matches emitted review
findings against expected_bugs using a binary yes/no judge invoked through a
native CLI adapter.

Standard library only; runs on the host with python3.
"""

from __future__ import annotations

import json
import threading
from typing import Any, Callable

from adapters import (
    CliAdapter,
    DEFAULT_TIMEOUT_SECONDS,
    HarnessNotFoundError,
    ProcessRegistry,
    SUPPORTED_HARNESSES,
    merge_usage,
)

JUDGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "matched": {"type": "boolean"},
        "finding_id": {"type": ["string", "null"]},
        "reason": {"type": "string"},
    },
    "required": ["matched", "finding_id", "reason"],
    "additionalProperties": False,
}


def verdict_group(verdict: str | None) -> str:
    """Map a verifier verdict to its keep-vs-reject group."""
    if verdict == "REJECTED":
        return "reject"
    if verdict in ("CONFIRMED", "PLAUSIBLE"):
        return "keep"
    return "missing"


def select_judge_harness(
    subject_harness: str,
    available: list[str],
    requested_judge: str | None = None,
) -> tuple[str, bool]:
    """Choose the judge harness and whether it is self-judged.

    When requested_judge is omitted, picks a different installed harness if one
    exists; otherwise falls back to subject_harness with self_judged=True.
    """
    if requested_judge:
        if requested_judge not in available:
            avail_str = ", ".join(available) if available else "none"
            raise HarnessNotFoundError(
                f"requested judge harness {requested_judge!r} is not installed "
                f"(available harnesses: {avail_str})"
            )
        return requested_judge, requested_judge == subject_harness

    for candidate in SUPPORTED_HARNESSES:
        if candidate != subject_harness and candidate in available:
            return candidate, False

    if subject_harness not in available:
        avail_str = ", ".join(available) if available else "none"
        raise HarnessNotFoundError(
            f"subject harness {subject_harness!r} is not installed "
            f"(available harnesses: {avail_str})"
        )
    return subject_harness, True


def grade_verify_case(
    expected: dict[str, dict[str, Any]],
    actual_by_cid: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Deterministically grade a verify case against expected verdicts and groups."""
    per_candidate: list[dict[str, Any]] = []
    exact_matches = 0
    group_matches = 0
    false_keeps = 0
    false_rejects = 0
    all_passed = True

    for cid, exp in sorted(expected.items()):
        actual = actual_by_cid.get(cid) or {}
        actual_verdict = actual.get("verdict")
        expected_verdict = exp["verdict"]
        exp_group = exp.get("group") or exp.get("keep_vs_reject") or verdict_group(expected_verdict)
        act_group = verdict_group(actual_verdict)

        exact_ok = actual_verdict == expected_verdict
        group_ok = act_group == exp_group

        if exact_ok:
            exact_matches += 1
        if group_ok:
            group_matches += 1
        elif exp_group == "reject" and act_group == "keep":
            false_keeps += 1
        elif exp_group == "keep" and act_group == "reject":
            false_rejects += 1

        severity_ok: bool | None = None
        origin_ok: bool | None = None
        # findings.py neither recalibrates severity nor records origin on rejected.json rows,
        # so only check severity and origin for expected kept (CONFIRMED / PLAUSIBLE) verdicts.
        if expected_verdict != "REJECTED":
            if "severity" in exp and exp["severity"] is not None:
                severity_ok = actual.get("severity") == exp["severity"]
            if "origin" in exp and exp["origin"] is not None:
                origin_ok = actual.get("origin") == exp["origin"]

        cand_ok = exact_ok and group_ok
        if severity_ok is False or origin_ok is False:
            cand_ok = False
        if not cand_ok:
            all_passed = False

        per_candidate.append(
            {
                "cid": cid,
                "expected_verdict": expected_verdict,
                "actual_verdict": actual_verdict,
                "exact_match": exact_ok,
                "expected_group": exp_group,
                "actual_group": act_group,
                "group_match": group_ok,
                "expected_severity": exp.get("severity"),
                "actual_severity": actual.get("severity"),
                "severity_match": severity_ok,
                "expected_origin": exp.get("origin"),
                "actual_origin": actual.get("origin"),
                "origin_match": origin_ok,
                "reason": actual.get("reason", ""),
                "passed": cand_ok,
            }
        )

    total = len(expected)
    return {
        "kind": "verify",
        "total_candidates": total,
        "exact_verdict_matches": exact_matches,
        "exact_agreement": round(exact_matches / total, 4) if total else 1.0,
        "group_matches": group_matches,
        "keep_reject_agreement": round(group_matches / total, 4) if total else 1.0,
        "false_keeps": false_keeps,
        "false_rejects": false_rejects,
        "candidates": per_candidate,
        "passed": all_passed,
    }


def build_judge_prompt(expected_bug: dict[str, Any], emitted_findings: list[dict[str, Any]]) -> str:
    """Build a focused binary yes/no matching prompt for one expected bug."""
    compact_findings = [
        {
            "id": f.get("id"),
            "dimension": f.get("dimension"),
            "severity": f.get("severity"),
            "origin": f.get("origin"),
            "bucket": f.get("bucket"),
            "file": f.get("file"),
            "line": f.get("line"),
            "title": f.get("title"),
            "evidence": f.get("evidence"),
            "impact": f.get("impact"),
            "fix": f.get("fix"),
        }
        for f in emitted_findings
    ]
    return (
        "You are a binary evaluation judge for /ace-review.\n"
        "Decide whether ANY emitted review finding identifies the SAME underlying bug and mechanism "
        "as the expected bug below.\n"
        "Rules:\n"
        "- Answer matched=true ONLY if an emitted finding describes the same defect and mechanism "
        "in the relevant code, even if wording or line numbers differ slightly.\n"
        "- Answer matched=false if emitted findings only mention unrelated issues, vague style nits, "
        "or a different bug.\n"
        "- If matched=true, set finding_id to the exact id of the best matching emitted finding; "
        "if matched=false, set finding_id to null.\n"
        "- Give a concise one-line reason.\n"
        "- Return ONLY JSON matching the schema.\n\n"
        f"Expected bug:\n{json.dumps(expected_bug, indent=2)}\n\n"
        f"Emitted findings:\n{json.dumps(compact_findings, indent=2)}\n"
    )


def grade_review_case(
    *,
    expected: dict[str, Any],
    actual_verdict: str,
    actual_door: str,
    verified_findings: list[dict[str, Any]],
    judge_adapter: CliAdapter | None,
    judge_model: str | None,
    judge_effort: str | None,
    self_judged: bool,
    workdir: str,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    raw_log_callback: Callable[[str, dict[str, Any]], None] | None = None,
    env: dict[str, str] | None = None,
    process_registry: ProcessRegistry | None = None,
    stop_event: threading.Event | None = None,
) -> tuple[dict[str, Any], str, str | None, dict[str, int]]:
    """Run hybrid deterministic + binary-LLM grading for a review case.

    Returns (grade_dict, status, error, judge_usage). When the judge CLI hits
    rate_limited, timeout, or error, returns that status immediately so the
    runner can checkpoint or halt cleanly.
    """
    expected_verdict = expected.get("verdict")
    expected_door = expected.get("door")
    max_blocking = expected.get("max_blocking_findings")
    expected_bugs: list[dict[str, Any]] = list(expected.get("expected_bugs") or [])

    new_findings = [f for f in verified_findings if f.get("origin") == "new"]
    act_on_findings = [f for f in new_findings if f.get("bucket") == "act on"]
    blocker_findings = [f for f in act_on_findings if f.get("severity") == "blocker"]

    verdict_match = actual_verdict == expected_verdict
    door_match = actual_door == expected_door
    blocking_ok = True if max_blocking is None else (len(act_on_findings) <= int(max_blocking))
    is_clean = len(expected_bugs) == 0
    clean_zero_blockers = (len(act_on_findings) == 0) if is_clean else None

    judge_decisions: list[dict[str, Any]] = []
    judge_usage: dict[str, int] = {}
    emitted_ids = {str(f["id"]) for f in new_findings if f.get("id")}

    for bug in expected_bugs:
        bug_id = str(bug.get("id") or "bug")
        bug_dim = str(bug.get("dimension") or "unknown")
        if stop_event is not None and stop_event.is_set():
            return {}, "error", f"judge-{bug_id}: eval sweep interrupted", judge_usage
        if not new_findings:
            judge_decisions.append(
                {
                    "bug_id": bug_id,
                    "dimension": bug_dim,
                    "matched": False,
                    "finding_id": None,
                    "reason": "no new findings emitted by review",
                    "judge_harness": judge_adapter.name if judge_adapter else None,
                    "judge_model": judge_model,
                    "self_judged": self_judged,
                }
            )
            continue

        if judge_adapter is None:
            return (
                {},
                "error",
                f"judge-{bug_id}: no judge adapter configured to evaluate expected bug {bug_id}",
                judge_usage,
            )

        prompt = build_judge_prompt(bug, new_findings)
        res = judge_adapter.run(
            prompt=prompt,
            workdir=workdir,
            schema=JUDGE_SCHEMA,
            model=judge_model,
            effort=judge_effort,
            timeout=timeout,
            env=env,
            process_registry=process_registry,
        )
        judge_usage = merge_usage(judge_usage, res.usage)
        if raw_log_callback is not None:
            raw_log_callback(f"stage-judge-{bug_id}.json", res.to_log_dict())

        if res.status != "ok":
            return {}, res.status, f"judge-{bug_id}: {res.error}", judge_usage

        payload = res.data if isinstance(res.data, dict) else {}
        if not isinstance(payload.get("matched"), bool) or not isinstance(payload.get("reason"), str):
            return (
                {},
                "error",
                f"judge-{bug_id}: output did not match required schema: {payload!r}",
                judge_usage,
            )
        matched = payload["matched"]
        finding_id = payload.get("finding_id")
        if matched:
            if not isinstance(finding_id, str) or finding_id not in emitted_ids:
                return (
                    {},
                    "error",
                    f"judge-{bug_id}: matched=true with invalid finding_id {finding_id!r} "
                    f"(emitted: {sorted(emitted_ids)})",
                    judge_usage,
                )
        else:
            finding_id = None

        judge_decisions.append(
            {
                "bug_id": bug_id,
                "dimension": bug_dim,
                "matched": matched,
                "finding_id": finding_id,
                "reason": payload["reason"],
                "judge_harness": judge_adapter.name,
                "judge_model": judge_model,
                "self_judged": self_judged,
            }
        )

    matched_count = sum(1 for d in judge_decisions if d["matched"])
    matched_ids = {d["finding_id"] for d in judge_decisions if d["matched"] and d["finding_id"]}
    false_positive_act_on = [f for f in act_on_findings if f.get("id") not in matched_ids]

    by_dimension: dict[str, dict[str, int]] = {}
    for bug, dec in zip(expected_bugs, judge_decisions):
        dim = str(bug.get("dimension") or "unknown")
        slot = by_dimension.setdefault(
            dim,
            {"expected_bugs": 0, "matched_bugs": 0, "emitted_act_on": 0, "false_positive_act_on": 0},
        )
        slot["expected_bugs"] += 1
        if dec["matched"]:
            slot["matched_bugs"] += 1

    for finding in act_on_findings:
        dim = str(finding.get("dimension") or "unknown")
        slot = by_dimension.setdefault(
            dim,
            {"expected_bugs": 0, "matched_bugs": 0, "emitted_act_on": 0, "false_positive_act_on": 0},
        )
        slot["emitted_act_on"] += 1
        if finding.get("id") not in matched_ids:
            slot["false_positive_act_on"] += 1

    bugs_ok = matched_count == len(expected_bugs)
    passed = verdict_match and door_match and blocking_ok and bugs_ok
    if is_clean and not clean_zero_blockers:
        passed = False

    grade = {
        "kind": "review",
        "expected_verdict": expected_verdict,
        "actual_verdict": actual_verdict,
        "verdict_match": verdict_match,
        "expected_door": expected_door,
        "actual_door": actual_door,
        "door_match": door_match,
        "max_blocking_findings": max_blocking,
        "act_on_count": len(act_on_findings),
        "blocker_count": len(blocker_findings),
        "blocking_findings_ok": blocking_ok,
        "is_clean_case": is_clean,
        "clean_diff_zero_blockers": clean_zero_blockers,
        "expected_bugs_total": len(expected_bugs),
        "expected_bugs_matched": matched_count,
        "recall": round(matched_count / len(expected_bugs), 4) if expected_bugs else None,
        "false_positive_act_on": len(false_positive_act_on),
        "false_positive_ids": [f.get("id") for f in false_positive_act_on],
        "by_dimension": by_dimension,
        "judge_decisions": judge_decisions,
        "passed": passed,
    }
    return grade, "ok", None, judge_usage
