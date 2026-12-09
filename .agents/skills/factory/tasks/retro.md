# Task: retro

Inspect recently merged ace-rs factory PRs, find where humans had to step in after `ship` or where
review rounds spun, and propose concrete improvements to AGENTS.md, the skills, or `prepare.py`.

`$F` is `python3 .agents/skills/factory/scripts/factory.py` run from the ace-rs checkout.

## 1. Collect data

Run:

```bash
$F retro-data
```

It returns every merged `factory/*` PR in `ACE-Collective/ace-rs` since the last `--mark`, with its
review rounds, stops, human comments, and `changed_after_ship` (commits humans added after the last
`ship` verdict). Also run:

```bash
python3 .agents/skills/ace-review/scripts/findings.py stats
```

If `prs` is empty, report that no new factory PRs merged since `since` and stop.

## 2. Look for patterns

Group what you see into concrete, repeatable failure modes:

- **Missed by `/ace-review`:** bugs or style/doc issues humans caught in `maintainer_comments` or
  `changed_after_ship` that a reviewer or mechanical check in `prepare.py` should have caught.
- **False positives or churn:** findings verifiers repeatedly rejected, or fixes that triggered
  follow-up findings in the next round.
- **Process friction:** stops (`needs-human`), missing labels, worktree/check failures, or vague
  tickets that needed `needs-info`.

Do not invent work if the merged PRs were clean.

## 3. Propose

Summarize the patterns for the user with PR links and concrete small edits (a line in AGENTS.md's
*Engineering values*, a bullet in a dimension file, a mechanical lead in `prepare.py`, or a task step
in `factory/tasks/`).

If the user asks to file the retro's improvements as an issue so `/factory` can implement them:
- Write the issue using the `issue-authoring` skill and `unslop` (every proposed edit specified, with
  *Risks*).
- File it with `$F issue-create --title <title> --body-file <file> --label DevEx --label factory:ready`
  (this is the one exception where `/factory retro` may add `factory:ready` itself, once the user
  approves).
- Mark the retro cursor with `$F retro-data --mark` only once the findings have been reviewed or filed.
