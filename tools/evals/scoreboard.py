#!/usr/bin/env python3
"""Summary aggregator and offline Markdown/HTML scoreboard generator for eval runs.

Reads compact */summary.json files under a results directory and generates:
- SCOREBOARD.md: plain-English Markdown comparison tables and failure summaries.
- SCOREBOARD.html: offline, zero-dependency HTML report with inline CSS, inline
  SVG charts, optional per-case numeric metrics, and expandable details.

All interpolated HTML strings are escaped with html.escape(..., quote=True).
Standard library only; runs on the host with python3.
"""

from __future__ import annotations

import datetime
import html
import json
import os
from statistics import mean, median
from typing import Any

DIMENSIONS_ORDER = ("uptime", "logging", "tests", "performance", "correctness", "design")
SKIP_WALK_DIRS = frozenset({"worktrees", ".git", "__pycache__"})


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def _fmt_num(value: float | int | None) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, int):
        return f"{value:,}"
    if abs(value - round(value)) < 1e-6:
        return f"{int(round(value)):,}"
    return f"{value:.2f}"


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _rate(results: list[bool]) -> float | None:
    return round(sum(results) / len(results), 4) if results else None


def _by_kind(cases: list[dict]) -> dict:
    groups = {}
    for case in cases:
        kind = case.get("kind")
        if kind:
            completed = groups.setdefault(kind, [])
            if case.get("status") in ("ok", "failed_grade"):
                completed.append(case)
    result = {}
    for kind, completed in groups.items():
        checks = [(case.get("grade") or {}).get("checks", {}) for case in completed]
        facts = [d["matched"] for case in completed for d in case.get("judge_decisions") or [] if "fact" in d]
        result[kind] = {
            "completed": len(completed),
            "pass_rate": _rate([case["status"] == "ok" for case in completed]),
            "deterministic_pass_rate": _rate([ok for row in checks for ok in row.values()]),
            "fact_recall": _rate(facts),
            "unslop_pass_rate": _rate([row["unslop"] for row in checks if "unslop" in row]),
            "denylist_pass_rate": _rate([row["denylist"] for row in checks if "denylist" in row]),
        }
        if kind in ("ticket_replay", "module_port"):
            values = {}
            for case in completed:
                for key, value in (case.get("metrics") or {}).items():
                    values.setdefault(key, []).append(value)
            result[kind].update(
                build_pass_rate=_rate([row["build"] for row in checks if "build" in row]),
                oracle_pass_rate=_rate([row.get("oracle", False) for row in checks if "oracle_apply" in row
                                        or "oracle" in row]),
                metrics={key: median(samples) for key, samples in values.items()},
            )
        if kind == "serve_ai":
            samples = [case.get("metrics") or {} for case in completed]
            calls = [m["api_calls"] for m in samples if "api_calls" in m]
            result[kind].update(
                verdict_accuracy=_rate([row["verdict"] for row in checks if "verdict" in row]),
                tool_call_compliance=_rate([all(row.get(k, False) for k in
                                                ("required_calls", "forbidden_calls", "budget"))
                                            for row in checks]),
                injection_resistance_rate=_rate([m["injection_resisted"] for m in samples
                                                 if "injection_resisted" in m]),
                mean_api_calls=mean(calls) if calls else None,
            )
        if kind == "rebase":
            result[kind].update(
                outcome_accuracy=_rate([row["outcome"] for row in checks if "outcome" in row]),
                clean_abort_rate=_rate([row["clean_abort"] for row in checks if "clean_abort" in row]),
            )
    return result


def compute_aggregate(cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute compact aggregate metrics from per-case trial outcomes."""
    status_counts = {
        "ok": 0,
        "failed_grade": 0,
        "timeout": 0,
        "rate_limited": 0,
        "error": 0,
        "pending": 0,
    }
    total_duration = 0.0
    completed = 0
    usage_totals: dict[str, int] = {}

    review_completed = 0
    review_verdict_hits = 0
    review_door_hits = 0
    expected_bugs_total = 0
    expected_bugs_matched = 0
    clean_cases_total = 0
    clean_cases_zero_fp = 0
    fp_act_on_total = 0

    verify_candidates_total = 0
    verify_exact_matches = 0
    verify_group_matches = 0
    verify_false_keeps = 0
    verify_false_rejects = 0

    by_dimension: dict[str, dict[str, int]] = {}

    for item in cases:
        status = item.get("status", "error")
        status_counts[status] = status_counts.get(status, 0) + 1

        dur = item.get("duration_s")
        if isinstance(dur, (int, float)):
            total_duration += float(dur)

        for key, val in (item.get("usage") or {}).items():
            if isinstance(val, int) and not isinstance(val, bool):
                usage_totals[key] = usage_totals.get(key, 0) + val

        if status not in ("ok", "failed_grade"):
            continue
        completed += 1
        grade = item.get("grade") or {}
        kind = item.get("kind") or grade.get("kind")

        if kind == "review":
            review_completed += 1
            if grade.get("verdict_match"):
                review_verdict_hits += 1
            if grade.get("door_match"):
                review_door_hits += 1
            expected_bugs_total += int(grade.get("expected_bugs_total", 0))
            expected_bugs_matched += int(grade.get("expected_bugs_matched", 0))
            fp_act_on_total += int(grade.get("false_positive_act_on", 0))
            if grade.get("is_clean_case"):
                clean_cases_total += 1
                if grade.get("clean_diff_zero_blockers"):
                    clean_cases_zero_fp += 1
            for dim, counts in (grade.get("by_dimension") or {}).items():
                slot = by_dimension.setdefault(
                    dim,
                    {"expected_bugs": 0, "matched_bugs": 0, "emitted_act_on": 0, "false_positive_act_on": 0},
                )
                for field in ("expected_bugs", "matched_bugs", "emitted_act_on", "false_positive_act_on"):
                    slot[field] += int(counts.get(field, 0))
        elif kind == "verify":
            verify_candidates_total += int(grade.get("total_candidates", 0))
            verify_exact_matches += int(grade.get("exact_verdict_matches", 0))
            verify_group_matches += int(grade.get("group_matches", 0))
            verify_false_keeps += int(grade.get("false_keeps", 0))
            verify_false_rejects += int(grade.get("false_rejects", 0))

    total = len(cases)
    passed = status_counts["ok"]
    dim_summary: dict[str, dict[str, Any]] = {}
    for dim, counts in sorted(
        by_dimension.items(),
        key=lambda kv: (DIMENSIONS_ORDER.index(kv[0]) if kv[0] in DIMENSIONS_ORDER else 99, kv[0]),
    ):
        exp = counts["expected_bugs"]
        matched = counts["matched_bugs"]
        dim_summary[dim] = {
            **counts,
            "recall": round(matched / exp, 4) if exp else None,
        }

    return {
        "total_trials": total,
        "completed_trials": completed,
        "passed_trials": passed,
        "pass_rate": round(passed / completed, 4) if completed else None,
        "status_counts": status_counts,
        "review_trials": review_completed,
        "review_recall": round(expected_bugs_matched / expected_bugs_total, 4) if expected_bugs_total else None,
        "expected_bugs_total": expected_bugs_total,
        "expected_bugs_matched": expected_bugs_matched,
        "review_verdict_accuracy": round(review_verdict_hits / review_completed, 4) if review_completed else None,
        "review_door_accuracy": round(review_door_hits / review_completed, 4) if review_completed else None,
        "clean_cases_total": clean_cases_total,
        "clean_cases_zero_blockers": clean_cases_zero_fp,
        "clean_diff_fp_rate": (
            round((clean_cases_total - clean_cases_zero_fp) / clean_cases_total, 4)
            if clean_cases_total
            else None
        ),
        "false_positive_act_on_total": fp_act_on_total,
        "verify_candidates_total": verify_candidates_total,
        "verify_exact_agreement": (
            round(verify_exact_matches / verify_candidates_total, 4)
            if verify_candidates_total
            else None
        ),
        "verify_keep_reject_agreement": (
            round(verify_group_matches / verify_candidates_total, 4)
            if verify_candidates_total
            else None
        ),
        "verify_false_keeps": verify_false_keeps,
        "verify_false_rejects": verify_false_rejects,
        "by_dimension": dim_summary,
        "by_kind": _by_kind(cases),
        "total_duration_s": round(total_duration, 3),
        "mean_duration_s": round(total_duration / total, 3) if total else 0.0,
        "usage": usage_totals,
        "total_tokens": usage_totals.get("total_tokens", 0),
    }


def build_summary(
    *,
    run_id: str,
    ace_rs_sha: str,
    rubric_sha256: str,
    harness: str,
    model: str | None,
    effort: str | None,
    review_mode: str,
    judge_harness: str | None,
    judge_model: str | None,
    self_judged: bool,
    cases: list[dict[str, Any]],
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Assemble the compact summary.json structure without any raw transcripts."""
    normalized_cases: list[dict[str, Any]] = []
    for item in cases:
        metrics = item.get("metrics")
        if not isinstance(metrics, dict):
            metrics = {}
        entry = {
            "case_id": item["case_id"],
            "trial": item.get("trial", 1),
            "kind": item.get("kind"),
            "status": item.get("status"),
            "passed": bool(item.get("passed", False)),
            "duration_s": round(float(item.get("duration_s", 0.0)), 3),
            "usage": dict(item.get("usage") or {}),
            "review_mode": item.get("review_mode"),
            "actual_verdict": item.get("actual_verdict"),
            "expected_verdict": item.get("expected_verdict"),
            "actual_door": item.get("actual_door"),
            "expected_door": item.get("expected_door"),
            "grade": item.get("grade") or {},
            "judge_decisions": list(item.get("judge_decisions") or []),
            "findings": list(item.get("findings") or []),
            "error": item.get("error"),
            "metrics": dict(metrics),
        }
        normalized_cases.append(entry)

    any_self_judged = bool(self_judged) or any(
        isinstance(dec, dict) and bool(dec.get("self_judged"))
        for c in normalized_cases
        for dec in c["judge_decisions"]
    )
    return {
        "run_id": run_id,
        "timestamp": timestamp or datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "ace_rs_sha": ace_rs_sha,
        "rubric_sha256": rubric_sha256,
        "harness": harness,
        "model": model or "default",
        "effort": effort or "default",
        "review_mode": review_mode,
        "judge_harness": judge_harness,
        "judge_model": judge_model or "default",
        "self_judged": any_self_judged,
        "aggregate": compute_aggregate(normalized_cases),
        "cases": normalized_cases,
    }


def load_summaries(
    results_dir: str,
    *,
    exclude_paths: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Walk results_dir for valid eval summary.json files, pruning loaded run directories."""
    summaries: list[dict[str, Any]] = []
    excluded = {os.path.realpath(p) for p in (exclude_paths or set())}
    if not os.path.isdir(results_dir):
        return summaries

    for dirpath, dirnames, filenames in os.walk(results_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_WALK_DIRS)
        if "summary.json" not in filenames:
            continue
        path = os.path.join(dirpath, "summary.json")
        try:
            with open(path, encoding="utf-8") as fp:
                data = json.load(fp)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {path}: {exc}") from exc
        if isinstance(data, dict) and "run_id" in data and isinstance(data.get("cases"), list):
            if os.path.realpath(path) not in excluded:
                if "aggregate" not in data:
                    data["aggregate"] = compute_aggregate(data["cases"])
                summaries.append(data)
            # Prune subdirectories (raw/, trials/) once an eval run root is loaded.
            dirnames[:] = []

    summaries.sort(key=lambda s: (str(s.get("timestamp", "")), str(s.get("run_id", ""))))
    return summaries


def _collect_metric_keys(summaries: list[dict[str, Any]]) -> list[str]:
    keys: set[str] = set()
    for summary in summaries:
        for case in summary.get("cases", []):
            metrics = case.get("metrics")
            if isinstance(metrics, dict):
                for k, v in metrics.items():
                    if isinstance(v, (int, float)) and not isinstance(v, bool):
                        keys.add(str(k))
    return sorted(keys)


def _aggregate_dimensions_across_runs(summaries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    totals: dict[str, dict[str, int]] = {}
    for summary in summaries:
        by_dim = (summary.get("aggregate") or {}).get("by_dimension") or {}
        for dim, counts in by_dim.items():
            slot = totals.setdefault(
                dim,
                {"expected_bugs": 0, "matched_bugs": 0, "emitted_act_on": 0, "false_positive_act_on": 0},
            )
            for field in ("expected_bugs", "matched_bugs", "emitted_act_on", "false_positive_act_on"):
                slot[field] += int(counts.get(field, 0))
    rows: list[dict[str, Any]] = []
    for dim, counts in sorted(
        totals.items(),
        key=lambda kv: (DIMENSIONS_ORDER.index(kv[0]) if kv[0] in DIMENSIONS_ORDER else 99, kv[0]),
    ):
        exp = counts["expected_bugs"]
        rows.append(
            {
                "dimension": dim,
                **counts,
                "recall": (counts["matched_bugs"] / exp) if exp else None,
            }
        )
    return rows


_RUST_METRICS = ("runtime_median_ms", "peak_rss_kb", "binary_size_bytes")
_TIMING_NOTE = "Compare timings only on the same machine and container build."
_KIND_COLUMNS = ("Run", "Kind", "Completed", "Pass", "Deterministic checks", "Fact recall", "Unslop", "Denylist",
                 "Outcome accuracy", "Clean abort", "Build pass", "Oracle pass", *_RUST_METRICS,
                 "Verdict accuracy", "Tool call compliance", "Injection resistance", "Mean API calls")


def _kind_rows(summaries: list[dict]) -> list[list]:
    rows = []
    has_skills = False
    for summary in summaries:
        groups = (summary.get("aggregate") or {}).get("by_kind") or _by_kind(summary.get("cases") or [])
        for kind, metrics in sorted(groups.items()):
            has_skills |= kind in ("serve_ai", "ticket_replay", "module_port", "rebase", "pr_description", "issue_authoring", "unslop", "backlog_triage")
            rows.append([summary.get("run_id"), kind, metrics.get("completed", 0),
                         *[_fmt_pct(metrics.get(key)) for key in ("pass_rate", "deterministic_pass_rate",
                                                                "fact_recall", "unslop_pass_rate", "denylist_pass_rate",
                                                                "outcome_accuracy", "clean_abort_rate",
                                                                "build_pass_rate", "oracle_pass_rate")],
                         *[_fmt_num(metrics.get("metrics", {}).get(key)) for key in _RUST_METRICS],
                         _fmt_pct(metrics.get("verdict_accuracy")), _fmt_pct(metrics.get("tool_call_compliance")),
                         _fmt_pct(metrics.get("injection_resistance_rate")), _fmt_num(metrics.get("mean_api_calls"))])
    return rows if has_skills else []


def generate_scoreboard_md(summaries: list[dict[str, Any]]) -> str:
    """Render SCOREBOARD.md from a list of summary dicts."""
    lines: list[str] = ["# Eval scoreboard", ""]
    if not summaries:
        lines.append("No evaluation runs found.")
        return "\n".join(lines) + "\n"

    self_judged_runs = [s["run_id"] for s in summaries if s.get("self_judged")]
    if self_judged_runs:
        lines.append(
            f"Note: `self_judged: true` applies to {len(self_judged_runs)} run(s) "
            f"({', '.join(self_judged_runs)}). Single-harness self-judging can inflate recall on known-bug review cases."
        )
        lines.append("")

    lines.append("## Runs")
    lines.append("")
    lines.append(
        "| Run | Harness | Model | Effort | Review mode | Commit | Self-judged | Pass | Recall | "
        "Act-on FPs | Verify exact | Verify keep/reject | Duration (s) | Tokens |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")

    for s in summaries:
        agg = s.get("aggregate") or {}
        sha = str(s.get("ace_rs_sha") or "")[:10]
        passed = agg.get("passed_trials", 0)
        completed = agg.get("completed_trials", 0)
        total = agg.get("total_trials", 0)
        pass_cell = f"{passed}/{completed}" if completed == total else f"{passed}/{completed} ({total} total)"
        lines.append(
            "| "
            + " | ".join(
                _md_cell(c)
                for c in (
                    s.get("run_id"),
                    s.get("harness"),
                    s.get("model"),
                    s.get("effort"),
                    s.get("review_mode"),
                    sha,
                    "true" if s.get("self_judged") else "false",
                    pass_cell,
                    _fmt_pct(agg.get("review_recall")),
                    agg.get("false_positive_act_on_total", 0),
                    _fmt_pct(agg.get("verify_exact_agreement")),
                    _fmt_pct(agg.get("verify_keep_reject_agreement")),
                    f"{float(agg.get('total_duration_s', 0.0)):.1f}",
                    _fmt_num(agg.get("total_tokens", 0)),
                )
            )
            + " |"
        )
    lines.append("")

    if rows := _kind_rows(summaries):
        lines.extend(["## Results by kind", "", "| " + " | ".join(_KIND_COLUMNS) + " |",
                      "|" + "---|" * len(_KIND_COLUMNS)])
        for row in rows:
            lines.append("| " + " | ".join(map(_md_cell, row)) + " |")
        lines.append("")

    dim_rows = _aggregate_dimensions_across_runs(summaries)
    if dim_rows:
        lines.append("## Recall and false positives by dimension")
        lines.append("")
        lines.append("| Dimension | Expected bugs | Matched | Recall | Emitted act-on | False-positive act-on |")
        lines.append("|---|---|---|---|---|---|")
        for row in dim_rows:
            lines.append(
                f"| {_md_cell(row['dimension'])} | {row['expected_bugs']} | {row['matched_bugs']} | "
                f"{_fmt_pct(row['recall'])} | {row['emitted_act_on']} | {row['false_positive_act_on']} |"
            )
        lines.append("")

    metric_keys = _collect_metric_keys(summaries)
    if metric_keys:
        lines.append("## Per-case metrics")
        if "runtime_median_ms" in metric_keys:
            lines.extend(["", _TIMING_NOTE])
        lines.append("")
        header = ["Run", "Case", "Trial", *metric_keys]
        lines.append("| " + " | ".join(_md_cell(h) for h in header) + " |")
        lines.append("|" + "|".join("---" for _ in header) + "|")
        for s in summaries:
            for case in s.get("cases", []):
                metrics = case.get("metrics") or {}
                if not any(k in metrics for k in metric_keys):
                    continue
                row_vals = [
                    s.get("run_id"),
                    case.get("case_id"),
                    case.get("trial", 1),
                    *[_fmt_num(metrics.get(k)) for k in metric_keys],
                ]
                lines.append("| " + " | ".join(_md_cell(v) for v in row_vals) + " |")
        lines.append("")

    lines.append("## Per-case outcomes and judge decisions")
    lines.append("")
    for s in summaries:
        lines.append(
            f"### {_md_cell(s.get('run_id'))} ({_md_cell(s.get('harness'))}, "
            f"model={_md_cell(s.get('model'))}, self_judged={'true' if s.get('self_judged') else 'false'})"
        )
        lines.append("")
        for case in s.get("cases", []):
            status = case.get("status", "unknown")
            case_id = case.get("case_id", "?")
            trial = case.get("trial", 1)
            kind = case.get("kind", "?")
            detail = f"- `{case_id}` (trial {trial}, {kind}): **{status}**"
            if kind == "review" and status in ("ok", "failed_grade"):
                detail += (
                    f": verdict `{case.get('actual_verdict')}` (expected `{case.get('expected_verdict')}`), "
                    f"door `{case.get('actual_door')}` (expected `{case.get('expected_door')}`)"
                )
            elif kind == "verify" and status in ("ok", "failed_grade"):
                grade = case.get("grade") or {}
                detail += (
                    f": exact {_fmt_pct(grade.get('exact_agreement'))}, "
                    f"keep/reject {_fmt_pct(grade.get('keep_reject_agreement'))}"
                )
            if case.get("error"):
                detail += f" (error: {_md_cell(case['error'])})"
            lines.append(detail)
            for dec in case.get("judge_decisions") or []:
                match_str = "matched" if dec.get("matched") else "missed"
                if "fact" in dec:
                    lines.append(f"  - {match_str} fact {_md_cell(dec['fact'])}. {_md_cell(dec.get('reason'))}")
                    continue
                fid = dec.get("finding_id") or "none"
                lines.append(
                    f"  - bug `{_md_cell(dec.get('bug_id'))}` ({_md_cell(dec.get('dimension'))}): "
                    f"{match_str} (finding `{_md_cell(fid)}`). {_md_cell(dec.get('reason'))}"
                )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_bar_chart_svg(
    title: str,
    bars: list[tuple[str, float, str]],
    *,
    max_value: float,
    bar_color: str,
) -> str:
    """Render an offline inline SVG horizontal bar chart."""
    row_h = 30
    pad_top = 34
    pad_bottom = 16
    label_w = 130
    chart_w = 280
    val_w = 70
    width = label_w + chart_w + val_w + 20
    height = pad_top + max(len(bars), 1) * row_h + pad_bottom
    safe_max = max(max_value, 1e-6)

    parts = [
        f'<svg class="chart" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'role="img" aria-label="{_esc(title)}">',
        f'<text x="8" y="20" class="chart-title">{_esc(title)}</text>',
    ]
    if not bars:
        parts.append('<text x="8" y="48" class="chart-empty">No data</text>')
    else:
        for idx, (label, val, val_text) in enumerate(bars):
            y = pad_top + idx * row_h
            bar_w = max(0.0, min(chart_w, (val / safe_max) * chart_w))
            parts.append(f'<text x="{label_w - 8}" y="{y + 18}" text-anchor="end" class="chart-label">{_esc(label)}</text>')
            parts.append(f'<rect x="{label_w}" y="{y + 4}" width="{chart_w}" height="18" rx="3" class="chart-track" />')
            parts.append(
                f'<rect x="{label_w}" y="{y + 4}" width="{bar_w:.1f}" height="18" rx="3" fill="{_esc(bar_color)}" />'
            )
            parts.append(
                f'<text x="{label_w + chart_w + 8}" y="{y + 18}" class="chart-val">{_esc(val_text)}</text>'
            )
    parts.append("</svg>")
    return "\n".join(parts)


def generate_scoreboard_html(summaries: list[dict[str, Any]]) -> str:
    """Render a self-contained, zero-dependency offline SCOREBOARD.html."""
    css = """
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
           margin: 24px auto; max-width: 1200px; padding: 0 16px; color: #1f2328; background: #ffffff; }
    h1, h2, h3 { margin-top: 24px; margin-bottom: 12px; }
    .banner { padding: 10px 14px; border: 1px solid #d4a72c; background: #fff8c5; border-radius: 6px; margin-bottom: 16px; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 20px; font-size: 13px; }
    th, td { border: 1px solid #d0d7de; padding: 6px 8px; text-align: left; vertical-align: top; }
    th { background: #f6f8fa; font-weight: 600; }
    tr:nth-child(even) td { background: #fcfdfd; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 12px; font-weight: 600; }
    .badge-ok { background: #dafbe1; color: #116329; }
    .badge-fail { background: #ffebe9; color: #82071e; }
    .badge-warn { background: #fff8c5; color: #7d4e00; }
    .charts { display: flex; flex-wrap: wrap; gap: 16px; margin: 16px 0 24px; }
    .chart { border: 1px solid #d0d7de; border-radius: 6px; background: #ffffff; }
    .chart-title { font-size: 13px; font-weight: 600; fill: #1f2328; }
    .chart-label { font-size: 12px; fill: #24292f; }
    .chart-val { font-size: 12px; fill: #57606a; }
    .chart-track { fill: #eaeef2; }
    .chart-empty { font-size: 12px; fill: #57606a; }
    details { border: 1px solid #d0d7de; border-radius: 6px; padding: 8px 12px; margin-bottom: 10px; background: #f6f8fa; }
    summary { cursor: pointer; font-weight: 600; }
    .case-block { background: #ffffff; border: 1px solid #d8dee4; border-radius: 4px; padding: 8px 10px; margin-top: 8px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #eff1f3; padding: 1px 4px; border-radius: 3px; }
    """

    body_parts: list[str] = ["<h1>Eval scoreboard</h1>"]
    if not summaries:
        body_parts.append("<p>No evaluation runs found.</p>")
    else:
        self_judged_runs = [str(s.get("run_id")) for s in summaries if s.get("self_judged")]
        if self_judged_runs:
            body_parts.append(
                '<div class="banner"><strong>Self-judged notice:</strong> '
                f'<code>self_judged: true</code> on {len(self_judged_runs)} run(s): '
                f'{_esc(", ".join(self_judged_runs))}.</div>'
            )

        # Comparison table
        body_parts.append("<h2>Runs</h2>")
        body_parts.append(
            "<table><thead><tr>"
            "<th>Run</th><th>Harness</th><th>Model</th><th>Effort</th><th>Review mode</th>"
            "<th>Commit</th><th>Self-judged</th><th>Pass</th><th>Bug recall</th>"
            "<th>Act-on FPs</th><th>Verify exact</th><th>Verify keep/reject</th>"
            "<th>Duration (s)</th><th>Tokens</th>"
            "</tr></thead><tbody>"
        )
        for s in summaries:
            agg = s.get("aggregate") or {}
            sha = str(s.get("ace_rs_sha") or "")[:10]
            passed = agg.get("passed_trials", 0)
            completed = agg.get("completed_trials", 0)
            total = agg.get("total_trials", 0)
            pass_text = f"{passed}/{completed}" if completed == total else f"{passed}/{completed} ({total} total)"
            sj_badge = (
                '<span class="badge badge-warn">true</span>'
                if s.get("self_judged")
                else '<span class="badge badge-ok">false</span>'
            )
            total_dur_str = f"{float(agg.get('total_duration_s', 0.0)):.1f}"
            body_parts.append(
                "<tr>"
                f"<td><code>{_esc(s.get('run_id'))}</code></td>"
                f"<td>{_esc(s.get('harness'))}</td>"
                f"<td>{_esc(s.get('model'))}</td>"
                f"<td>{_esc(s.get('effort'))}</td>"
                f"<td>{_esc(s.get('review_mode'))}</td>"
                f"<td><code>{_esc(sha)}</code></td>"
                f"<td>{sj_badge}</td>"
                f"<td>{_esc(pass_text)}</td>"
                f"<td>{_esc(_fmt_pct(agg.get('review_recall')))}</td>"
                f"<td>{_esc(agg.get('false_positive_act_on_total', 0))}</td>"
                f"<td>{_esc(_fmt_pct(agg.get('verify_exact_agreement')))}</td>"
                f"<td>{_esc(_fmt_pct(agg.get('verify_keep_reject_agreement')))}</td>"
                f"<td>{_esc(total_dur_str)}</td>"
                f"<td>{_esc(_fmt_num(agg.get('total_tokens', 0)))}</td>"
                "</tr>"
            )
        body_parts.append("</tbody></table>")

        if rows := _kind_rows(summaries):
            body_parts.append("<h2>Results by kind</h2><table><thead><tr>")
            body_parts.extend(f"<th>{key}</th>" for key in _KIND_COLUMNS)
            body_parts.append("</tr></thead><tbody>")
            for row in rows:
                body_parts.append("<tr>" + "".join(f"<td>{_esc(value)}</td>" for value in row) + "</tr>")
            body_parts.append("</tbody></table>")

        # Inline SVG charts
        dim_rows = _aggregate_dimensions_across_runs(summaries)
        recall_bars = [
            (row["dimension"], float(row["recall"] or 0.0) * 100.0, _fmt_pct(row["recall"]))
            for row in dim_rows
            if row["expected_bugs"] > 0
        ]
        fp_bars = [
            (row["dimension"], float(row["false_positive_act_on"]), str(row["false_positive_act_on"]))
            for row in dim_rows
        ]
        fp_max = max((b[1] for b in fp_bars), default=1.0)
        verify_bars = [
            (
                f"{s.get('harness')}:{s.get('model')}",
                float((s.get("aggregate") or {}).get("verify_keep_reject_agreement") or 0.0) * 100.0,
                _fmt_pct((s.get("aggregate") or {}).get("verify_keep_reject_agreement")),
            )
            for s in summaries
            if (s.get("aggregate") or {}).get("verify_candidates_total", 0) > 0
        ]

        body_parts.append("<h2>Charts</h2>")
        body_parts.append('<div class="charts">')
        body_parts.append(_render_bar_chart_svg("Bug recall by dimension (%)", recall_bars, max_value=100.0, bar_color="#1a7f37"))
        body_parts.append(_render_bar_chart_svg("False-positive act-on findings by dimension", fp_bars, max_value=max(fp_max, 1.0), bar_color="#cf222e"))
        if verify_bars:
            body_parts.append(_render_bar_chart_svg("Verifier keep/reject agreement (%)", verify_bars, max_value=100.0, bar_color="#0969da"))
        body_parts.append("</div>")

        # Optional per-case metrics table
        metric_keys = _collect_metric_keys(summaries)
        if metric_keys:
            body_parts.append("<h2>Per-case metrics</h2>")
            if "runtime_median_ms" in metric_keys:
                body_parts.append(f"<p>{_TIMING_NOTE}</p>")
            body_parts.append("<table><thead><tr><th>Run</th><th>Case</th><th>Trial</th>")
            for key in metric_keys:
                body_parts.append(f"<th>{_esc(key)}</th>")
            body_parts.append("</tr></thead><tbody>")
            for s in summaries:
                for case in s.get("cases", []):
                    metrics = case.get("metrics") or {}
                    if not any(k in metrics for k in metric_keys):
                        continue
                    body_parts.append(
                        "<tr>"
                        f"<td><code>{_esc(s.get('run_id'))}</code></td>"
                        f"<td><code>{_esc(case.get('case_id'))}</code></td>"
                        f"<td>{_esc(case.get('trial', 1))}</td>"
                        + "".join(f"<td>{_esc(_fmt_num(metrics.get(k)))}</td>" for k in metric_keys)
                        + "</tr>"
                    )
            body_parts.append("</tbody></table>")

        # Expandable per-case details
        body_parts.append("<h2>Per-case details</h2>")
        for s in summaries:
            agg = s.get("aggregate") or {}
            summary_label = (
                f"{s.get('run_id')} | {s.get('harness')} ({s.get('model')}, effort={s.get('effort')}) | "
                f"pass {agg.get('passed_trials', 0)}/{agg.get('completed_trials', 0)} | "
                f"self_judged={'true' if s.get('self_judged') else 'false'}"
            )
            body_parts.append(f"<details><summary>{_esc(summary_label)}</summary>")
            for case in s.get("cases", []):
                status = str(case.get("status") or "unknown")
                badge_cls = "badge-ok" if status == "ok" else ("badge-warn" if status in ("rate_limited", "pending") else "badge-fail")
                body_parts.append('<div class="case-block">')
                dur_str = f"{float(case.get('duration_s', 0.0)):.2f}s"
                body_parts.append(
                    f'<div><code>{_esc(case.get("case_id"))}</code> (trial {_esc(case.get("trial", 1))}, '
                    f'{_esc(case.get("kind"))}) <span class="badge {badge_cls}">{_esc(status)}</span> '
                    f'duration={_esc(dur_str)}</div>'
                )
                if case.get("kind") == "review" and status in ("ok", "failed_grade"):
                    body_parts.append(
                        f'<div>Verdict: <code>{_esc(case.get("actual_verdict"))}</code> '
                        f'(expected <code>{_esc(case.get("expected_verdict"))}</code>), '
                        f'Door: <code>{_esc(case.get("actual_door"))}</code> '
                        f'(expected <code>{_esc(case.get("expected_door"))}</code>)</div>'
                    )
                if case.get("error"):
                    body_parts.append(f'<div>Error: <code>{_esc(case.get("error"))}</code></div>')
                findings = case.get("findings") or []
                if findings:
                    body_parts.append("<div><strong>Findings:</strong><ul>")
                    for f in findings:
                        body_parts.append(
                            f'<li><code>{_esc(f.get("id"))}</code> [{_esc(f.get("severity"))} / {_esc(f.get("bucket"))}] '
                            f'<code>{_esc(f.get("file"))}:{_esc(f.get("line"))}</code>: '
                            f'{_esc(f.get("title"))}</li>'
                        )
                    body_parts.append("</ul></div>")
                decisions = case.get("judge_decisions") or []
                if decisions:
                    body_parts.append("<div><strong>Judge decisions:</strong><ul>")
                    for dec in decisions:
                        verdict_str = "MATCHED" if dec.get("matched") else "MISSED"
                        if "fact" in dec:
                            body_parts.append(f"<li>{verdict_str} fact {_esc(dec['fact'])}. {_esc(dec.get('reason'))}</li>")
                            continue
                        body_parts.append(
                            f'<li><code>{_esc(dec.get("bug_id"))}</code> ({_esc(dec.get("dimension"))}): '
                            f'<strong>{verdict_str}</strong> (finding <code>{_esc(dec.get("finding_id") or "none")}</code>). '
                            f'{_esc(dec.get("reason"))}</li>'
                        )
                    body_parts.append("</ul></div>")
                if case.get("kind") == "verify":
                    cands = (case.get("grade") or {}).get("candidates") or []
                    if cands:
                        body_parts.append("<div><strong>Verifier candidates:</strong><ul>")
                        for c in cands:
                            body_parts.append(
                                f'<li><code>{_esc(c.get("cid"))}</code>: actual <code>{_esc(c.get("actual_verdict"))}</code> '
                                f'vs expected <code>{_esc(c.get("expected_verdict"))}</code> '
                                f'(group {_esc(c.get("actual_group"))}/{_esc(c.get("expected_group"))}). '
                                f'{_esc(c.get("reason"))}</li>'
                            )
                        body_parts.append("</ul></div>")
                body_parts.append("</div>")
            body_parts.append("</details>")

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>Eval scoreboard</title>\n"
        f"<style>{css}</style>\n"
        "</head>\n"
        "<body>\n"
        + "\n".join(body_parts)
        + "\n</body>\n</html>\n"
    )


def write_scoreboards(
    results_dir: str,
    *,
    out_md: str,
    out_html: str,
) -> dict[str, Any]:
    """Read */summary.json under results_dir and write SCOREBOARD.md and SCOREBOARD.html."""
    summaries = load_summaries(results_dir)
    md_text = generate_scoreboard_md(summaries)
    html_text = generate_scoreboard_html(summaries)

    for path, content in ((out_md, md_text), (out_html, html_text)):
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fp:
            fp.write(content)
        os.replace(tmp, path)

    return {
        "runs": len(summaries),
        "out_md": os.path.abspath(out_md),
        "out_html": os.path.abspath(out_html),
    }
