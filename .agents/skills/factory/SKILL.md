---
name: factory
description: "Autonomous ticket-to-PR pipeline for ace-rs and its sibling site workspaces: take a ticket labeled factory:ready, implement it in a worktree, open a draft PR, run /ace-review until it ships or stops, and mark the PR ready for review. Never merges. Use when asked to run the factory on a ticket, poll ready tickets, run a factory retro, or check factory setup (doctor)."
argument-hint: "<ticket> | ready | stale | doctor | models | labels | retro"
---

# /factory

One ticket goes from `factory:ready` to a draft PR that passed `/ace-review`, and then to ready for
review. Merging is always a human decision: `/factory` never merges a PR and never pushes to `main`.

The arguments are `$ARGUMENTS`. The skill directory is `$S` (`.agents/skills/factory` in the ace-rs
checkout), and its script is `$F` (`python3 .agents/skills/factory/scripts/factory.py`), run on the
host from the ace-rs checkout, where `gh`, `az`, and `docker` are logged in.

## Modes

- **`doctor`**: run `$F doctor`, print its findings, and stop.
- **`models`**: run `$F models`, print the resolved model tiers and per-task assignments, and stop.
- **`labels`**: run `$F labels` to create any missing `factory:*` labels in `ACE-Collective/ace-rs`.
- **`ready`**: run `$F ready` and list any promoted PRs in `needs_rebase` (which have Git conflicts
  or migration collisions against `main` and should be rebased before claiming new tickets), then
  the open tickets labeled `factory:ready`, along with `active_count`/`max_concurrent` slots,
  `recommended_batch` (non-overlapping picks with at most one migration ticket), and each ticket's
  `overlaps_in_progress`, `overlaps_open_prs`, `file_overlaps`, and `migration_overlaps`. Ask which
  to run unless told to take the first one, preferring `needs_rebase` PRs first and then tickets in
  `recommended_batch`.
- **`stale`**: run `$F stale` (or `$F stale --requeue` to add `factory:ready` back onto each
  conflicting ticket) and report open promoted `factory/*` PRs whose base moved with Git conflicts
  or migration collisions.
- **`retro`**: read `$S/tasks/retro.md` and follow it.
- **`<ticket>`** (`N` for an `ACE-Collective/ace-rs` GitHub issue, `ado:N` for an Azure DevOps work
  item in a configured site workspace): drive that ticket until it reaches `promote` (then promote to
  `done`), `needs-info`, `needs-human`, `blocked`, or `not-ready`.

## The loop

The tracker is the state machine. Never trust memory over `$F state TICKET`.

1. Run `$F doctor` and `$F models` once per session before claiming a ticket. If any doctor check
   fails (`ok: false`), report it and stop.
2. Run `$F state TICKET`.
   - `done`, `needs-info`, `needs-human`, `blocked`, or `not-ready`: if `state.next` is `needs-human`
     and `factory:needs-human` is not yet on the ticket (for example, after hitting the review-round
     or rebase cap), run `$F release TICKET --to needs-human --body-file <file>` with `state.why`,
     and remove any leftover worktree with `$F worktree-remove TICKET`. Report why and stop.
   - `implement`, `review`, `rework`, `rebase`, or `promote`: if the ticket is not yet labeled
     `factory:in-progress`, run `$F claim TICKET`.
3. Run the task file for `state.next`:
   - **`promote`**: run `$S/tasks/promote.md` **inline** in the orchestrator (no fresh subagent
     spawn), unless `$F models` explicitly assigns a non-inline tier to `promote`.
   - **`implement`, `review`, `rework`, `rebase`**: run in a fresh subagent using the model tier
     from `$F models` (see *Model tiers* below), passing the ticket ref, `state.repo` (when set),
     and the live state JSON. Each runs in its own context so the reviewer does not inherit the
     author's assumptions and rework starts clean from the PR and the review bundle.
   - When the task finishes, validate its handoff JSON with `$F handoff <file>`. If invalid, fix the
     mismatch or stop with `needs-human`.
4. Re-run `$F state TICKET` and loop until it stops at `done`, `needs-info`, `needs-human`, or
   `blocked`.

## Model tiers

Skills declare abstract capability tiers (`heavy`, `standard`, `fast`) instead of vendor-specific
model names so every developer can use their own harness and models:

- `heavy`: `implement`, `rework`, `review` (orchestrator), dimension reviewers (`review_dimension`),
  `review_fixes`, and single-finding verifiers (`verify_single`).
- `standard`: conflict-free/mechanical `rebase` and batched finding verifiers (`verify_batch`).
- `fast`: `backlog_triage` (matching backlog candidates against similar issues).
- `inline`: `promote` (runs in the orchestrator without spawning a subagent).

Run `$F models` to resolve the active mapping. To customize models or reasoning effort for your own
harness, create git-ignored `local/factory/models.toml` in the ace-rs checkout:

```toml
[tiers.heavy]
model = "inherit"

[tiers.standard]
model = "sonnet"            # or "flash", or your harness's mid-tier model
reasoning_effort = "medium" # optional, used where the harness supports it

[tiers.fast]
model = "haiku"             # or "flash_lite", or your harness's lightest model
reasoning_effort = "low"

# Optional per-task overrides (a tier name or inline table):
[tasks]
# rebase = "heavy"
# verify_batch = { model = "sonnet", reasoning_effort = "low" }
```

When `local/factory/models.toml` is absent (`auto-standard` / `auto-fast`), map tiers with your
current harness's native subagent model selector without crossing providers:
- Antigravity (`invoke_subagent`): `heavy` -> `inherit`, `standard` -> `flash`, `fast` -> `flash_lite`.
- Claude Code (`Agent`): `heavy` -> omit (inherit session model), `standard` -> `sonnet` (or medium
  reasoning), `fast` -> `haiku` (or low reasoning).
- Codex or T3 `delegate_task`: `heavy` -> session model, `standard` -> same provider's mid-tier
  model or medium reasoning effort, `fast` -> same provider's lightest model or low reasoning effort.
- Any harness without subagent model selection: inherit the session model.

## Rules that always hold

- **No site or vendor detail in ace-rs.** Every write to `ACE-Collective/ace-rs` (push, PR title/body,
  PR asset filename/alt, comment, issue) goes through `$F`, which checks it against every site
  workspace's `.factory/public-denylist.toml` (discovered via `.site-workspaces`). Never bypass `$F`
  with raw `git push` or `gh`. A denylist catches names, not descriptions or pixels, so write all
  public prose generically and capture screenshots only from synthetic fixtures.
- **One heavy build at a time (serialized by build lock).** `dev_exec` and `/ace-review`'s
  `checks.sh` acquire a bounded `flock` on `/workspace/target/.ace-build.lock` inside `dev`. Let
  the lock serialize concurrent runs at full build parallelism: do not poll `ps` or `sysctl`, and
  do not manually set `CARGO_BUILD_JOBS=1` or edit `checks.sh` to throttle builds.
- **Cap concurrent runs and avoid conflict cascades.** `$F claim` caps active `factory:in-progress`
  tickets at `slots + 2` by default (3 with 1 build slot, 4 with 2 build slots from
  `tools/dev-build-slot --describe`; override with `ACE_RS_FACTORY_MAX_CONCURRENT`,
  `--max-concurrent`, or `--force`). It checks overlaps against both active tickets and all open
  unmerged `factory/*` PRs, warns on shared crates, and refuses without `--force` when a ticket
  shares an explicit file path/filename or would run a second migration alongside an active ticket
  or open PR. When a single review files multiple follow-up issues touching the same file (for
  example several warning-log or shutdown fixes in one handler), run them sequentially or combine
  them before claiming so they do not trigger serial rebases at merge time.
- **Never commit live overrides in a site workspace.** A site workspace PR must pin a tagged ace-rs
  commit (`make pinned`), never `.cargo/config.toml` from `make live`. When an `ace-rs` change
  produces a *Site operators* section (`pr-description` skill) and `.site-workspaces` lists site
  workspaces, `implement` opens a sibling site-workspace PR immediately for **tag-independent**
  changes that pass the site workspace's checks against its pinned `ace-rs` commit, and files a
  follow-up issue in the site workspace's configured tracker (`$F issue-create --repo <site>
  --dedupe <ace-rs PR URL>`) for **tag-dependent** changes that must wait for the `ace-rs` PR to
  merge and be tagged. Never tag a tag-dependent follow-up `factory:ready`. If a ticket's own
  primary deliverable depends on an unmerged ace-rs PR, stop the site part with `needs-human` once
  the ace-rs PR ships.
- **Stop early when stuck.** If a ticket is ambiguous, stop with `factory:needs-info` and ask one
  concrete question on the ticket. If a review hits 4 rounds without shipping (counted since the
  last stop or prior `ship` verdict, so post-rebase verification rounds get a fresh budget while
  the 3-rebase cap still bounds rebase churn), hits 3 rebases without settling, hits pending rule
  changes, or needs an architectural decision, stop with `factory:needs-human`.
- **Keep worktrees alive until promote or stop.** Keep the ticket's worktree(s) across normal
  `implement` -> `review` -> `rework` -> `rebase` handoffs so `$F worktree TICKET` reuses them
  without recreating the checkout on every phase. Remove the ticket's worktree(s) with
  `$F worktree-remove TICKET` only when `promote` finishes or when stopping with `needs-info` or
  `needs-human`.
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
