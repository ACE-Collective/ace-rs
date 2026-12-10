# Task: implement

Take a ticket with no open draft PR yet, build the fix or feature in a worktree, verify it, push the
branch, open a draft PR, label it, and hand off to `review`.

`$F` is `python3 .agents/skills/factory/scripts/factory.py` run from the ace-rs checkout.

## 1. Read the ticket and the code

Run `$F ticket TICKET`. Read the title, body, and all comments, plus the crates, migrations,
`deploy/aws/` files, or docs it names. Check `DESIGN.md`, `PLAN.md`'s *Decisions*, and
`docs/decisions/` so you do not reopen a settled decision.

## 2. Stop if the ticket is not buildable

Before writing code, check whether a real product or design decision is missing (two reasonable ways
to behave, an unspecified config key or permission, an open question with no owner answer, or a
site-workspace change that requires an unmerged ace-rs extension point first).

- If a decision is missing: write one concise question with concrete options to a scratch file, run
  `$F release TICKET --to needs-info --body-file <file>`, and hand off with `next_state: needs-info`.
- If the ticket asks for something that conflicts with a settled decision or requires manual AWS
  production changes you cannot make: run `$F release TICKET --to needs-human --body-file <file>`,
  and hand off with `next_state: needs-human`.

## 3. Create the worktree

Decide which repo(s) the ticket touches (`ace-rs`, or a configured site workspace from
`.site-workspaces`). Run:

```bash
$F worktree TICKET --repo <name>
```

It returns `worktrees.<name>.path`, `container_path`, `branch`, and `dev_exec`. Do all edits inside
`path`, and run all Cargo/sqlx/nextest commands through `dev_exec` (which runs in that repo's `dev`
container at `container_path` with `CARGO_TARGET_DIR=/workspace/target` under a bounded `flock` on
`/workspace/target/.ace-build.lock`).

Never edit the main checkout. Let `dev_exec`'s build lock serialize concurrent runs: do not poll
`ps` or `sysctl`, and do not throttle builds with `CARGO_BUILD_JOBS=1`.

## 4. Build test-first

- Follow the `tdd` skill for new behavior and tests, and `bug-fix` when fixing a bug (reproduce it
  red on the unfixed code first, fix the cause rather than the symptom, then prove it green).
- Follow AGENTS.md's *Engineering values* and *Conventions*: bounded waits, structured `tracing`
  fields with full error chains (`{e:#}`), typed errors in libraries (`thiserror`), no N+1 queries or
  OFFSET paging, no `sleep` or wall-clock assertions in tests, never widen pool containment, never
  edit an applied migration.
- If you add or edit a sqlx query macro or migration, run
  `cargo sqlx migrate run && cargo sqlx prepare --workspace -- --all-targets` through `dev_exec` and
  commit `.sqlx/`.
- Keep the change minimal and single-purpose. If a change could be a two-way door instead of a
  one-way door (`pr-description` skill, *Merge danger*), structure it as a two-way door unless the
  ticket requires the irreversible step.

## 5. Definition of done (checks)

Before pushing, run every check that applies through `dev_exec` (and on the host where noted):

- **ace-rs:**
  - `cargo fmt --all --check`
  - `cargo clippy --locked --all-targets <scope> -- -D warnings`
  - `cargo nextest run --locked <scope>` (including the red-then-green run for your new/bug-fix test)
  - `cargo test --doc --locked <scope>`
  - `cargo run --locked --quiet -p ace-wall-clock`
  - `tools/sqlx-check` (if any migration, `.sqlx/`, or `query*!` macro changed)
  - `cargo run --locked --quiet -p ace-layering` (if any `Cargo.toml` changed)
  - `bin/check-coexistence` (on the host in the worktree, if `compose*.yaml` or `docker/` changed)
  - `terraform validate && terraform test` in `deploy/aws/` (if `deploy/aws/` changed)
  - `python3 .agents/skills/ace-review/scripts/prepare.py --check --repo <worktree>` on the host
    until it prints `nothing found` (or only leads with an explicit justification comment)
- **Site workspace:**
  - `$F checks TICKET --repo <name>` (runs the site's `.factory/config.toml` checks)
  - `python3 .agents/skills/ace-review/scripts/prepare.py --check --repo <worktree>`

Check Docker disk space first (`docker run --rm alpine:3.24.2 df -h /`) if running heavy builds or
image tests.

## 6. Commit, push, open draft PR, and label

1. Commit cleanly in the worktree. The subject says what is true after the change (plain sentence, no
   type prefix); the body says why and records the checks run (including red-then-green test output
   for bug fixes).
2. Run `$F base-check TICKET --repo <name>`. If `rebase` is true (`origin/<base>` moved on
   overlapping files, merge conflicts, or migrations while you worked), run
   `git rebase origin/<base>`, resolve mechanical conflicts (or abort and release to `needs-human`
   on a semantic clash), and re-run any affected checks.
3. Run `$F verify TICKET --repo <name>` on the final committed tree before pushing. It runs
   `/ace-review`'s generated `checks.sh` under the build lock and caches the passing `checks.txt`
   keyed by `(tree, merge_base, scope)` so Round 1 review reuses it without rebuilding the same
   commit.
4. `$F push TICKET --repo <name>` (for ace-rs, this checks branch name, commit messages, and diff
   against every site workspace's denylist before pushing).
5. Write the PR description to a scratch file following the `pr-description` skill and `unslop`:
   opening summary (`Fixes #N` for a GitHub ticket), *Site operators* when the change needs anything
   from a site on upgrade, *Merge danger* (one-way or two-way door and blast radius), what changed,
   *Testing* (commands, counts, red/green runs, what was not run), and *Follow-ups*. One body per
   repo. A site workspace's body may link the ace-rs PR; an ace-rs body never names a site workspace.
6. `$F pr-create TICKET --repo <name> --title <title> --body-file <file>` for each repo (ace-rs
   first if both).
7. Label each PR: `$F pr-labels TICKET --repo <name>` prints the repo's labels, then `--add <label>`
   once per label. Give it the kind (`bug`, `enhancement`, `refactoring`, `documentation`), each area
   (`logging`, `performance`, `tests`, `GUI`, `security`, `DevEx`), and `breaking change` when it
   removes or renames an overlay key, API field, CLI option, or Terraform variable. Every PR gets
   exactly one door label, `one-way door` or `two-way door`, matching its *Merge danger* section.
   Before settling on a one-way door, try the restructurings that section lists. Only use labels the
   repo has. `design flaw` labels the issue describing a flaw, not the PR fixing one, and `factory:*`
   labels belong on the ticket, not the PR.

## 7. Hand off

Leave the clean, pushed worktree in place so `review` reuses it without recreating the checkout
(remove it with `$F worktree-remove TICKET` only if stopping with `needs-info` or `needs-human`).
Write the handoff JSON with `task: implement` and `next_state: review`, and validate it with
`$F handoff <file>`.
