# Task: rebase

Rebase an open PR whose base branch moved with overlapping files, merge conflicts, or a migration
collision, re-verify the build and tests, push the rebased branch, and hand off to `review`.

`$F` is `python3 .agents/skills/factory/scripts/factory.py` run from the ace-rs checkout.

## 1. Check state and move promoted PRs back to draft

1. Run `$F state TICKET` and find the open PR for `<name>` (`state.repo`). Confirm `state.next` is
   `rebase`.
2. If that PR has `draft: false` (it was already promoted and later conflicted with `origin/<base>`),
   run `$F pr-draft TICKET --repo <name>` so it cannot be merged before the rebased head passes
   `/ace-review`.

## 2. Set up the worktree and inspect the drift

1. Run `$F worktree TICKET --repo <name>` to get `path`, `container_path`, `branch`, and `dev_exec`.
2. Confirm `git -C <path> status --porcelain` is clean and `git -C <path> rev-parse HEAD` matches
   the PR's `head` from `$F state TICKET`. If a reused worktree is clean but behind `origin/<branch>`,
   fetch `origin <branch>` and fast-forward or reset to `origin/<branch>`.
3. Run `$F base-check TICKET --repo <name>` to see `base`, `behind`, `overlap`, `conflicts`, and
   `migration_conflicts`.

## 3. Rebase onto `origin/<base>`

1. Fetch `origin <base>` and run `git -C <path> rebase origin/<base>`.
2. If `git rebase` stops on conflicts:
   - Read the conflicting commits on `origin/<base>` (`git -C <path> log --oneline HEAD..origin/<base>`
     or `git -C <path> show <sha>`) so you understand what landed.
   - Resolve mechanical conflicts while keeping both `origin/<base>`'s changes and this PR's
     behavior: adjacent additions in `lib.rs` or test modules, imports, `Cargo.lock`, `.sqlx/` query
     cache files, and migration numbering.
   - If `origin/<base>` changed the design, deleted or reworked code this PR depends on, or makes
     the right resolution an architectural or product choice, run `git -C <path> rebase --abort`,
     write a concise stop note naming the conflicting commits and files to a scratch file, run
     `$F release TICKET --to needs-human --repo <name> --body-file <file>`, remove the worktree with
     `$F worktree-remove TICKET`, and hand off with `task: rebase`, `verdict: null`, and
     `next_state: needs-human`.
3. If `migration_conflicts` is non-empty (or this PR adds a migration whose number is at or below the
   highest migration on `origin/<base>`), rename the PR's new migration file(s) to the next free
   sequential number(s) above `origin/<base>`, update any references, and run
   `cargo sqlx migrate run && cargo sqlx prepare --workspace -- --all-targets` through `dev_exec`.

## 4. Re-verify after rebase

Run `$F verify TICKET --repo <name>` on the committed rebased tree (which runs fmt, clippy,
nextest, doctests, `ace-wall-clock`, `tools/sqlx-check`, and `ace-layering` under the build lock
and caches the passing `checks.txt` for `/ace-review` reuse), plus `bin/check-coexistence` if
`compose*.yaml` or `docker/` changed, `terraform validate && terraform test` if `deploy/aws/`
changed, and `python3 .agents/skills/ace-review/scripts/prepare.py --check --repo <path>` on the
host (or `$F checks TICKET --repo <name>` for a site workspace with a Cargo workspace; in one
without, `$F verify` already runs its `.factory/config.toml` checks).

- A clean text rebase over overlapping files can still fail compilation or tests. Fix mechanical
  fallout (imports, renamed helpers, regenerated `.sqlx/` data) and fold it into the branch cleanly.
- If a failure exposes a real semantic clash with `origin/<base>` that cannot be resolved without
  reopening the ticket's design, never push a broken branch: reset back to `origin/<branch>`
  (`git -C <path> reset --hard origin/<branch>`), release to `needs-human` with a concise
  explanation, remove the worktree, and hand off with `next_state: needs-human`.

## 5. Push, record the rebase, and hand off

1. Push the rebased branch with `$F push TICKET --repo <name>` (which runs the public-text check for
   `ace-rs` and force-with-lease pushes).
2. If the rebase changed test counts or commands worth reflecting in the PR description, update the
   PR body's *Testing* section with `$F pr-body TICKET --repo <name> --body-file <file>`.
3. Write a concise summary (following `unslop`) naming the new `origin/<base>` SHA, what conflicts
   or overlaps were resolved, and what checks passed, and post it with:
   ```bash
   $F comment TICKET --repo <name> --kind rebase --body-file <file>
   ```
4. Run `$F state TICKET` to confirm `state.next` (normally `review`; if `needs-human`, release with
   `state.why` and remove the worktree with `$F worktree-remove TICKET`). Otherwise leave the clean,
   pushed worktree in place so `review` reuses it.
5. Write the handoff JSON (`task: rebase`, `verdict: null`, `findings_open: []`,
   `next_state` matching `state.next`), and validate it with `$F handoff <file>`.
