# Task: review

Run one `/ace-review` round on the ticket's open draft PR in factory mode, file its backlog
candidates (pre-existing findings and new design flaws), post the report on the PR, align the PR's
door label and *Merge danger* section, and hand off.

`$F` is `python3 .agents/skills/factory/scripts/factory.py` run from the ace-rs checkout.

## 1. Set up the worktree and check the base

1. Check `$F base-check TICKET --repo <name>`. Never edit the branch in review. If `rebase` is true
   (`origin/<base>` moved on overlapping files, merge conflicts, or a migration collision after
   `state` dispatched `review`), do not review a stale merge-base: remove any worktree with
   `$F worktree-remove TICKET`, re-check `$F state TICKET` (releasing to `needs-human` only if
   `state.next` is `needs-human`, such as hitting the rebase cap), and hand off with `task: review`,
   `verdict: null`, and `next_state` matching `state.next` (`rebase` or `needs-human`).
2. Run `$F worktree TICKET --repo <name>` to get `path` and `dev_exec` at the PR's pushed head.
   Confirm `git -C <path> rev-parse HEAD` matches the PR's `head` from `$F state TICKET`.

## 2. Run `/ace-review --factory TICKET`

Follow `.agents/skills/ace-review/SKILL.md` (including its **Factory mode** section):

1. Run `prepare.py` on the host:
   ```bash
   python3 .agents/skills/ace-review/scripts/prepare.py \
     --repo <worktree path> --exec "<dev_exec>"
   ```
   Save the PR's title, labels, and body into `$B/pr.md` (use `gh pr view` or `az repos pr show`, or
   `$F pr-labels TICKET --repo <name>` for the labels).
2. Run `python3 .agents/skills/ace-review/scripts/findings.py known $B`.
3. Check `target.json`'s `checks_reused`:
   - If `true`, `$B/checks.txt` is already verified for this exact tree and merge-base. Skip running
     `checks.sh` and launch the `tests` reviewer immediately alongside the dimension reviewers.
   - Otherwise, run `sh $B/checks.sh > $B/checks.txt 2>&1` in the background while fanning out the
     dimension reviewers (`checks.sh` acquires the build lock automatically; do not poll `ps` or
     patch `CARGO_BUILD_JOBS=1`), then run the `tests` reviewer (and `fixes` in a fix round), then
     verify, tally, rank, and run `findings.py finish $B`.
4. Rate the whole change (`$B/diff.patch`) a one-way or two-way door by `rubric.md`'s *Merge danger*,
   compare with the PR's door label and *Merge danger* section, and write `$B/report.md`.

## 3. File the backlog

Before writing the final report links and posting the review, handle pre-existing findings and new
design flaws:

1. Run `$F backlog TICKET --repo <name> --bundle $B`.
2. If `candidates` is non-empty, inspect each candidate's `similar` list. Write `$B/backlog.json`, an
   array with one object per candidate id:
   - `{"id": "<id>", "duplicate": "#123"}` when an existing issue or work item already covers it.
   - `{"id": "<id>", "tracker": "<ace-rs | site repo>"}` when it is new (`tracker` is required only
     for a design flaw found in a site workspace). Optionally include `title` and `body` rewritten
     using the `issue-authoring` skill and `unslop` (especially if a flaw found in a site workspace
     needs generic ace-rs wording).
3. Run `$F file-backlog TICKET --repo <name> --bundle $B`. If `refused` is non-empty (public-text
   check rejected wording), rewrite that entry's `title`/`body` in `$B/backlog.json` generically and
   re-run `file-backlog`. Never edit the denylist.
4. Update `$B/report.md` so each new flaw and pre-existing finding links to its filed or matched
   issue (omitting the interactive "File them as issues?" prompt).

## 4. Finalize, post, and sync the door rating

```bash
python3 .agents/skills/ace-review/scripts/findings.py factory $B --verdict <ship|fix-first|rework>
$F post-review TICKET --repo <name> --bundle $B
```

Then make the PR match the round's *Merge danger* line:
- When the line says the door label is missing or wrong, run
  `$F pr-labels TICKET --repo <name> --add <door>`, plus `--remove <the other door>` when the PR has
  it (`$F pr-labels` with no flags prints its current labels).
- When the line says the *Merge danger* section is missing or wrong, rewrite that section alone
  (`pr-description` skill) and run `$F pr-body TICKET --repo <name> --body-file <file>`.

Do this every round, a `ship` included: `promote` marks the PR ready without another look.

`post-review` refuses when the PR's head moved since the review or when the report contains a term on
a site workspace's denylist: fix the report's wording (never the denylist) and re-run `post-review`.

## 5. Handle stops and hand off

Run `$F state TICKET` to see the live next state:
- If `state.next` is `needs-human` (for example, `held: rules` on pending rule changes, or the PR
  reached 4 rounds without shipping), write a short stop explanation to a scratch file and run
  `$F release TICKET --to needs-human --repo <name> --body-file <file>`.
- Run `$F worktree-remove TICKET`.
- Write the handoff JSON (`task: review`, `verdict`, `findings_open`, `next_state` matching
  `state.next`) and validate it with `$F handoff <file>`.
