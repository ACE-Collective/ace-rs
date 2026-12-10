# Task: promote

Mark every open draft PR for the ticket ready for review once every one has shipped with no
unanswered human comments, and clean up the ticket's worktree. Runs inline in the orchestrator by
default (no fresh subagent needed). Never merge.

`$F` is `python3 .agents/skills/factory/scripts/factory.py` run from the ace-rs checkout.

## Steps

1. Run `$F state TICKET` and verify `next` is `promote`.
2. Run `$F worktree-remove TICKET` to remove the ticket's worktree(s) now that the PR is ready.
3. Run `$F promote TICKET`. It marks each open draft PR ready for review and removes
   `factory:in-progress` and `factory:ready` from the ticket.
4. Write the handoff JSON with `task: promote`, `verdict: ship`, and `next_state: done`, and validate
   it with `$F handoff <file>`.
