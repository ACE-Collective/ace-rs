---
name: factory
description: "Autonomous ticket-to-PR pipeline for ace-rs and its sibling site workspaces: take a ticket labeled factory:ready, implement it in a worktree, open a draft PR, run /ace-review until it ships or stops, and mark the PR ready for review. Never merges. Use when asked to run the factory on a ticket, poll ready tickets, run a factory retro, or check factory setup (doctor)."
argument-hint: "<ticket> | ready | doctor | labels | retro"
---

# /factory

One ticket goes from `factory:ready` to a draft PR that passed `/ace-review`, and then to ready for
review. Merging is always a human decision: `/factory` never merges a PR and never pushes to `main`.

The arguments are `$ARGUMENTS`. The skill directory is `$S` (`.agents/skills/factory` in the ace-rs
checkout), and its script is `$F` (`python3 .agents/skills/factory/scripts/factory.py`), run on the
host from the ace-rs checkout, where `gh`, `az`, and `docker` are logged in.

## Modes

- **`doctor`**: run `$F doctor`, print its findings, and stop.
- **`labels`**: run `$F labels` to create any missing `factory:*` labels in `ACE-Collective/ace-rs`.
- **`ready`**: run `$F ready` and list the open tickets labeled `factory:ready`, along with
  `active_count`/`max_concurrent` slots and each ticket's `overlaps_in_progress` crates. Ask which
  to run unless told to take the first one, preferring tickets that do not overlap active crates.
- **`retro`**: read `$S/tasks/retro.md` and follow it.
- **`<ticket>`** (`N` for an `ACE-Collective/ace-rs` GitHub issue, `ado:N` for an Azure DevOps work
  item in a configured site workspace): drive that ticket until it reaches `promote` (then promote to
  `done`), `needs-info`, `needs-human`, `blocked`, or `not-ready`.

## The loop

The tracker is the state machine. Never trust memory over `$F state TICKET`.

1. Run `$F doctor` once per session before claiming a ticket. If any check fails (`ok: false`), report
   it and stop.
2. Run `$F state TICKET`.
   - `done`, `needs-info`, `needs-human`, `blocked`, or `not-ready`: if `state.next` is `needs-human`
     and `factory:needs-human` is not yet on the ticket (for example, after hitting the review-round
     or rebase cap), run `$F release TICKET --to needs-human --body-file <file>` with `state.why`.
     Report why and stop.
   - `implement`, `review`, `rework`, `rebase`, or `promote`: if the ticket is not yet labeled
     `factory:in-progress`, run `$F claim TICKET`.
3. Run the task file for `state.next` in a fresh subagent (`implement.md`, `review.md`, `rework.md`,
   `rebase.md`, or `promote.md`), passing the ticket ref, `state.repo` (when set), and the live
   state JSON.
   - Each task runs in its own context so the reviewer does not inherit the author's assumptions and
     rework starts clean from the PR and the review bundle.
   - When the task finishes, validate its handoff JSON with `$F handoff <file>`. If invalid, fix the
     mismatch or stop with `needs-human`.
4. Re-run `$F state TICKET` and loop until it stops at `done`, `needs-info`, `needs-human`, or
   `blocked`.

## Rules that always hold

- **No site or vendor detail in ace-rs.** Every write to `ACE-Collective/ace-rs` (push, PR title/body,
  comment, issue) goes through `$F`, which checks it against every site workspace's
  `.factory/public-denylist.toml` (discovered via `.site-workspaces`). Never bypass `$F` with raw
  `git push` or `gh`. A denylist catches names, not descriptions, so write all public prose
  generically too.
- **One heavy build at a time (serialized by build lock).** `dev_exec` and `/ace-review`'s
  `checks.sh` acquire a bounded `flock` on `/workspace/target/.ace-build.lock` inside `dev`. Let
  the lock serialize concurrent runs at full build parallelism: do not poll `ps` or `sysctl`, and
  do not manually set `CARGO_BUILD_JOBS=1` or edit `checks.sh` to throttle builds.
- **Cap concurrent runs.** `$F claim` caps active `factory:in-progress` tickets at 3 by default
  (`ACE_RS_FACTORY_MAX_CONCURRENT`, or `--max-concurrent` / `--force`), and reports any
  `overlap_warnings` for shared crates with active runs. Prefer non-overlapping tickets to avoid
  merge-conflict cascades.
- **Never commit live overrides in a site workspace.** A site workspace PR must pin a tagged ace-rs
  commit (`make pinned`), never `.cargo/config.toml` from `make live`. If a ticket spans ace-rs and a
  site workspace, the ace-rs PR lands and gets tagged first; if the site work depends on an unmerged
  ace-rs PR, stop the site part with `needs-human` once the ace-rs PR ships.
- **Stop early when stuck.** If a ticket is ambiguous, stop with `factory:needs-info` and ask one
  concrete question on the ticket. If a review hits 4 rounds without shipping, hits 3 rebases
  without settling, hits pending rule changes, or needs an architectural decision, stop with
  `factory:needs-human`.
- **Clean up worktrees.** Every task removes the ticket's worktree(s) with `$F worktree-remove TICKET`
  once its branch is pushed (or stops cleanly if work is unpushed).
- **Apply `unslop`** to every PR title, PR body, commit message, issue, and comment.

## Handoff JSON

Each task writes a JSON object and validates it with `$F handoff <file>`:

```json
{
  "task": "implement | review | rework | rebase | promote | retro",
  "repo": "ace-rs | <site workspace name> | null",
  "ticket": "78 | ado:1234",
  "pr_url": "https://... | null",
  "branch": "factory/78-... | null",
  "head_sha": "<40-char sha> | null",
  "verdict": "ship | fix-first | rework | null",
  "findings_open": ["R1-1"],
  "next_state": "implement | review | rework | rebase | promote | done | needs-info | needs-human | blocked | not-ready",
  "stop_reason": "one line when next_state is needs-info or needs-human, else null"
}
```
