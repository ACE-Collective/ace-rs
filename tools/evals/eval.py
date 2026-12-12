#!/usr/bin/env python3
"""Run workflow evals with native CLIs and render offline scoreboards.

Subcommands:
    eval.py harnesses
    eval.py run (--harness <claude|codex|agy> | --all-available | --resume <run-dir>) [options]
    eval.py export <bundle-dir> --id <case-id> --kind <review|verify> --out <cases-dir> [--no-public-check]
    eval.py scoreboard [--results-dir <path>] [--out-md <path>] [--out-html <path>]
    eval.py publish <run-dir> [--results-dir <path>] [--out-md <path>] [--out-html <path>] [--no-public-check]

Standard library only; runs on the host with python3.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from adapters import (  # noqa: E402
    AdapterError,
    DEFAULT_TIMEOUT_SECONDS,
    HarnessNotFoundError,
    SUPPORTED_HARNESSES,
    detect_harnesses,
)
from runner import (  # noqa: E402
    KINDS,
    EvalError,
    ExportError,
    default_repo_root,
    export_case,
    publish_run,
    run_eval_sweep,
)
from scoreboard import write_scoreboards  # noqa: E402

DEFAULT_RESULTS_REL = os.path.join("docs", "measurements", "evals", "results")
DEFAULT_OUT_MD_REL = os.path.join("docs", "measurements", "evals", "SCOREBOARD.md")
DEFAULT_OUT_HTML_REL = os.path.join("docs", "measurements", "evals", "SCOREBOARD.html")


def _default_run_id(harness_label: str) -> str:
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{harness_label}"


def _positive_int(raw: str) -> int:
    val = int(raw)
    if val < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return val


def _positive_float(raw: str) -> float:
    val = float(raw)
    if val <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return val


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # harnesses
    sub.add_parser("harnesses", help="Detect which of claude, codex, and agy are available on PATH")

    # run
    p_run = sub.add_parser("run", help="Run eval cases via native CLIs")
    target_grp = p_run.add_mutually_exclusive_group()
    target_grp.add_argument("--harness", choices=SUPPORTED_HARNESSES, help="Subject CLI harness to evaluate")
    target_grp.add_argument(
        "--all-available",
        action="store_true",
        help="Run the suite across every installed harness on PATH",
    )
    p_run.add_argument("--model", default=None, help="Model name passed to the subject CLI")
    p_run.add_argument("--effort", default=None, help="Reasoning effort level passed to the subject CLI")
    p_run.add_argument(
        "--review-mode",
        choices=("auto", "standard", "compact"),
        default=None,
        help="Reviewer fan-out mode (default: auto)",
    )
    p_run.add_argument(
        "--cases-dir",
        default=None,
        help="Directory holding eval case subdirectories (default: tools/evals/cases)",
    )
    p_run.add_argument(
        "--case",
        dest="cases",
        action="append",
        default=None,
        help="Run only the named case id (repeatable)",
    )
    p_run.add_argument("--allow-parallel-builds", action="store_true")
    p_run.add_argument("--kind", choices=KINDS, default=None, help="Filter cases by kind")
    p_run.add_argument(
        "--out-dir",
        default=None,
        help="Output directory for run artifacts (default: local/evals/<run-id>)",
    )
    p_run.add_argument("--trials", type=_positive_int, default=None, help="Trials per case (default: 1)")
    p_run.add_argument(
        "--concurrency",
        type=_positive_int,
        default=1,
        help="Max concurrent trials (default: 1)",
    )
    p_run.add_argument(
        "--timeout",
        type=_positive_float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Per-stage CLI timeout in seconds (default: {int(DEFAULT_TIMEOUT_SECONDS)})",
    )
    p_run.add_argument(
        "--judge-harness",
        choices=SUPPORTED_HARNESSES,
        default=None,
        help="Harness for binary bug-matching judge (default: another installed harness, or self-judged)",
    )
    p_run.add_argument("--judge-model", default=None, help="Model name for the judge CLI")
    p_run.add_argument(
        "--resume",
        default=None,
        help="Resume an existing run directory, skipping ok/failed_grade trials",
    )

    # export
    p_exp = sub.add_parser("export", help="Export a self-contained case directory from an /ace-review bundle")
    p_exp.add_argument("bundle_dir", help="Path to an existing /ace-review round bundle")
    p_exp.add_argument("--id", required=True, dest="case_id", help="Target case id")
    p_exp.add_argument("--kind", required=True, choices=("review", "verify"), help="Case kind")
    p_exp.add_argument("--out", required=True, dest="out_dir", help="Target cases directory")
    p_exp.add_argument(
        "--no-public-check",
        action="store_true",
        help="Skip public_text.py denylist check (allowed ONLY when --out is outside ace-rs)",
    )

    # scoreboard
    p_sb = sub.add_parser("scoreboard", help="Generate SCOREBOARD.md and offline SCOREBOARD.html")
    p_sb.add_argument(
        "--results-dir",
        default=None,
        help="Directory holding */summary.json run outputs (default: docs/measurements/evals/results)",
    )
    p_sb.add_argument(
        "--out-md",
        default=None,
        help="Output path for SCOREBOARD.md (default: docs/measurements/evals/SCOREBOARD.md)",
    )
    p_sb.add_argument(
        "--out-html",
        default=None,
        help="Output path for SCOREBOARD.html (default: docs/measurements/evals/SCOREBOARD.html)",
    )

    # publish
    p_pub = sub.add_parser(
        "publish",
        help="Copy compact summary.json into results-dir and regenerate SCOREBOARD.md and SCOREBOARD.html",
    )
    p_pub.add_argument("run_dir", help="Completed eval run directory containing summary.json")
    p_pub.add_argument(
        "--results-dir",
        default=None,
        help="Target results directory (default: docs/measurements/evals/results)",
    )
    p_pub.add_argument(
        "--out-md",
        default=None,
        help="Output path for SCOREBOARD.md (default: docs/measurements/evals/SCOREBOARD.md)",
    )
    p_pub.add_argument(
        "--out-html",
        default=None,
        help="Output path for SCOREBOARD.html (default: docs/measurements/evals/SCOREBOARD.html)",
    )
    p_pub.add_argument(
        "--no-public-check",
        action="store_true",
        help="Skip public_text.py denylist check (allowed ONLY when every output path resolves outside ace-rs)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "harnesses":
            info = detect_harnesses()
            print(json.dumps(info, indent=2))
            return 0

        if args.command == "export":
            result = export_case(
                args.bundle_dir,
                case_id=args.case_id,
                kind=args.kind,
                out_cases_dir=args.out_dir,
                no_public_check=args.no_public_check,
            )
            print(json.dumps(result, indent=2))
            return 0

        if args.command == "scoreboard":
            root = default_repo_root()
            result = write_scoreboards(
                args.results_dir or os.path.join(root, DEFAULT_RESULTS_REL),
                out_md=args.out_md or os.path.join(root, DEFAULT_OUT_MD_REL),
                out_html=args.out_html or os.path.join(root, DEFAULT_OUT_HTML_REL),
            )
            print(json.dumps(result, indent=2))
            return 0

        if args.command == "publish":
            root = default_repo_root()
            result = publish_run(
                args.run_dir,
                results_dir=args.results_dir or os.path.join(root, DEFAULT_RESULTS_REL),
                out_md=args.out_md or os.path.join(root, DEFAULT_OUT_MD_REL),
                out_html=args.out_html or os.path.join(root, DEFAULT_OUT_HTML_REL),
                no_public_check=args.no_public_check,
                repo_root=root,
            )
            print(json.dumps(result, indent=2))
            return 0

        if args.command == "run":
            root = default_repo_root()
            if args.resume:
                if args.all_available:
                    parser.error("--resume cannot be combined with --all-available")
                summary = run_eval_sweep(
                    harness=args.harness or "",
                    cases_dir=args.cases_dir or "",
                    out_dir=args.resume,
                    repo_root=root,
                    model=args.model,
                    effort=args.effort,
                    review_mode=args.review_mode,
                    case_ids=args.cases,
                    kind=args.kind,
                    trials=args.trials,
                    concurrency=args.concurrency,
                    allow_parallel_builds=args.allow_parallel_builds,
                    timeout=args.timeout,
                    judge_harness=args.judge_harness,
                    judge_model=args.judge_model,
                    resume_dir=args.resume,
                )
                print(json.dumps(summary, indent=2))
                return 0

            cases_dir = args.cases_dir or os.path.join(root, "tools", "evals", "cases")
            review_mode = args.review_mode or "auto"
            trials = args.trials if args.trials is not None else 1
            if args.all_available:
                avail = detect_harnesses()["available"]
                if not avail:
                    raise HarnessNotFoundError(
                        "no supported CLI harnesses (claude, codex, agy) found on PATH"
                    )
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                summaries = []
                for h in avail:
                    if args.out_dir:
                        h_out = os.path.join(args.out_dir, h)
                    else:
                        h_out = os.path.join(root, "local", "evals", f"{stamp}-{h}")
                    summaries.append(
                        run_eval_sweep(
                            harness=h,
                            cases_dir=cases_dir,
                            out_dir=h_out,
                            repo_root=root,
                            model=args.model,
                            effort=args.effort,
                            review_mode=review_mode,
                            case_ids=args.cases,
                            kind=args.kind,
                            trials=trials,
                            concurrency=args.concurrency,
                            allow_parallel_builds=args.allow_parallel_builds,
                            timeout=args.timeout,
                            judge_harness=args.judge_harness,
                            judge_model=args.judge_model,
                        )
                    )
                print(json.dumps({"runs": summaries}, indent=2))
                return 0

            if not args.harness:
                parser.error("one of --harness, --all-available, or --resume is required")

            out_dir = args.out_dir or os.path.join(root, "local", "evals", _default_run_id(args.harness))
            summary = run_eval_sweep(
                harness=args.harness,
                cases_dir=cases_dir,
                out_dir=out_dir,
                repo_root=root,
                model=args.model,
                effort=args.effort,
                review_mode=review_mode,
                case_ids=args.cases,
                kind=args.kind,
                trials=trials,
                concurrency=args.concurrency,
                allow_parallel_builds=args.allow_parallel_builds,
                timeout=args.timeout,
                judge_harness=args.judge_harness,
                judge_model=args.judge_model,
            )
            print(json.dumps(summary, indent=2))
            return 0
    except (AdapterError, EvalError, ExportError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
