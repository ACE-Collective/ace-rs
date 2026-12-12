# Read-only workflow evals

Run the synthetic cases with a locally installed CLI. The first command uses a model.
The second runs the offline tests with fake CLIs.

```sh
python3 tools/evals/eval.py run --harness codex --cases-dir tools/evals/fixtures --kind unslop
python3 -m unittest discover -s tools/evals
```

Use `--kind pr_description`, `issue_authoring`, `unslop` or `backlog_triage` to select a workflow.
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

## Reading the results

The results by kind table counts completed trials, including failed grades. It excludes
errors, timeouts and unfinished trials. The pass rate counts trials that passed every check
and preserved every fact. The deterministic rate counts individual checks. Fact recall
counts facts the judge matched. The unslop and denylist rates include only trials where
that check ran. A metric with no observations reads `n/a`.
