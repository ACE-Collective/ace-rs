# Workflow evals

Run the synthetic cases with a locally installed CLI. The first command uses a model.
The second runs the offline tests with fake CLIs.

```sh
python3 tools/evals/eval.py run --harness codex --cases-dir tools/evals/fixtures --kind unslop
python3 -m unittest discover -s tools/evals
```

Use `--kind pr_description`, `issue_authoring`, `unslop`, `backlog_triage`, `rebase`,
`ticket_replay` or `module_port` to select a workflow.
The default case directory holds the historical review and verification cases.

## Writing a case

Copy the corresponding synthetic fixture and change its `id` in `case.json`. Each case needs
a unique ID because the runner saves results by ID. Put the material the subject should see in
`input`. Keep grading criteria in `expected`. If the subject needs source files, set
`base_sha` and include `diff.patch`. The runner applies the patch in a detached worktree.
Omit the SHA or use `null` for an empty temporary directory.

A case can supply a synthetic `denylist.toml` to check public text. Each entry needs a reason
and either text or a regular expression. Publication still checks the workspace denylists.

The grader asks a second CLI about each required or preserved fact. If only one CLI is
available, the report marks the run as self-judged. Backlog triage uses no judge. Its
`expected.decisions` maps each candidate ID to a duplicate reference or a tracker.
Set `rewrite` to true when an issue needs a generic public title and body.

## Rebase trials

Run one live trial with the installed CLI of your choice.

```sh
python3 tools/evals/eval.py run --harness codex --cases-dir tools/evals/fixtures \
  --kind rebase --case rebase-mechanical-synthetic
```

Only rebase trials request workspace writes. Each trial creates a standalone clone of a
temporary local origin that rejects pushes. The CLI gets disposable copies of the rebase
instructions and writing rules. The runner removes the clone and origin even if the CLI fails.
A CLI permission error appears in the trial result. Keep the sandbox enabled.

For a rebase fixture, omit `base_sha`. Map relative file names to UTF-8 text in `input.base`.
Apply `input.main` and `input.feature` separately to that base. Use `null` to delete a file.
Set `expected.outcome` to `rebased` or `needs_human`. The synthetic cases show how to specify
required and forbidden snippets, unchanged files, a migration directory and facts the judge
must find in the stop summary.

Only use trusted fixtures. An optional `expected.check` names a Python script beside
`case.json`. It runs on the host with a 30-second timeout in a temporary copy of the
committed files. Treat those files as untrusted input. The mechanical case compiles the
merged Python file without running it.

## Rust trials

After rebuilding the dev image with GNU time, start the dev service. Populate its Cargo
registry with a normal trusted build first. The trials cannot download dependencies or reach
databases. Run the synthetic cases with either kind.

```sh
python3 tools/evals/eval.py run --harness codex --cases-dir tools/evals/fixtures --kind ticket_replay
python3 tools/evals/eval.py run --harness claude --cases-dir tools/evals/fixtures --kind module_port
```

The runner checks dev health before calling the model. It creates a detached worktree at
`base_sha` under `local/evals/worktrees/`. The CLI starts in an empty directory and requests
file operations, read-only Git commands and checks through JSON. Use a CLI version that
accepts the sandbox flags in `adapters.py`. Use an agy profile without plugins or MCP servers.

The host runner reserves a slot through `tools/dev-build-slot`. Each requested check gets a
disposable container with networking disabled. It sees the trial and Cargo dependencies
read-only. The build target lives in memory and counts toward the dev service's memory limit
for the trial. Grading starts in a fresh container. Sweeps with Rust trials run serially
unless you pass both `--allow-parallel-builds` and a higher `--concurrency`.

Use a trusted case directory outside the trial checkout. Pin a full commit SHA. Give a
replay a `ticket.md` and `target_crates`, or a port a `module_spec.md` and `crate_name`.
The runner reads those files directly and ignores `diff.patch`. By default a model can change
only the named crates. Override `allowed_paths` with a list of file names or directory names
ending in `/`. Set `expected.door` to `one-way` or `two-way` to check the answer.

The grader compares the model's file list with Git, checks the summary and runs formatting,
Clippy, the wall-clock check on changed Rust files and nextest. Ports also run the layering
check. Set `differences_budget` to allow added difference rows. The default is zero.
For hidden tests, set `oracle_test_patch` to a patch file beside `case.json`. It should add a
standalone test absent from the base commit. The grader applies the patch after editing ends
and runs nextest again, optionally with a nextest expression in `oracle_test_filter`.
The pinned commit must enable nextest's default JUnit report at
`target/nextest/default/junit.xml`. The grader compares the reports and requires at least
one new test to run and pass. A patch that conflicts with the model's edits fails the grade.
A patch that fails against the original commit produces a runner error, so resume retries it.

A passing case with a `benchmark` builds the named `package` and binary `target` in release
mode and passes `args` to it. One warmup precedes `runs` measured iterations (default 5).
Each has a `timeout_s` (default 60 seconds). The grader records the executable's byte size
and each run's elapsed milliseconds and peak resident memory in kilobytes. Times include
process startup and GNU time overhead. Compare medians only on the same machine and
container build. Optional limits are `max_runtime_ms`, `max_peak_rss_kb` and
`max_binary_size_bytes` inside `benchmark`. Without limits the values are informational.

## Reading the results

The results by kind table counts completed trials, including failed grades. It excludes
errors, timeouts and unfinished trials. The pass rate counts trials that passed every check
and preserved every fact. The deterministic rate counts individual checks. Fact recall
counts facts the judge matched. The unslop and denylist rates include only trials where
that check ran. A metric with no observations reads `n/a`.

Outcome accuracy counts completed rebase trials where the reported outcome matched the
case. Clean abort rate counts only cases that require a stop. It measures whether the
original feature commit is checked out with a clean tree and no rebase in progress.
