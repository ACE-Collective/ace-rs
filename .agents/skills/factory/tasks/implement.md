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
- **Evidence for performance and GUI tickets (`pr-description` skill):**
  - If the ticket improves performance, gather before-and-after measurements comparing `origin/<base>`
    against your implementation on the same synthetic workload: structural counts or query plans
    (SQL round-trips, rows scanned, lock counts, `EXPLAIN (ANALYZE, BUFFERS)`) plus a quick
    reproducible timing run in the dev container across representative input sizes. Clean up any
    temporary benchmark code before committing and never add wall-clock assertions to tests.
  - If the ticket changes what analysts see or interact with in the GUI (not backend-only GUI
    logging or shutdown changes), capture before/after screenshot(s) or a short GIF using only
    synthetic fixture data (reusing the throwaway-database and pinned headless Chromium pattern in
    `tools/help-screenshots/run`). For `ace-rs`, upload each PNG/GIF with
    `$F pr-asset TICKET --repo ace-rs --file <path> [--name <slug>] [--alt "<description>"]` and
    embed the returned Markdown in the PR description. For Azure DevOps site workspaces, open the
    draft PR first, run `$F pr-asset`, and add the returned Markdown with `$F pr-body`.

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
  - `$F checks TICKET --repo <name>` (runs the site's `.factory/config.toml` checks; skip it in a
    site with no root `Cargo.toml`, where `$F verify` in step 6 runs the same checks)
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
   `Fixes #N` (for a GitHub ticket) plus a 2 to 3 sentence plain-English summary, *Site operators*
   when the change needs anything from a site on upgrade, *Merge danger* (one-way or two-way door
   and blast radius), conceptual *How it works* (with a table or Mermaid diagram when flow or
   structure is clearer visually, avoiding file-by-file diff narration), *Performance* before/after
   measurements for performance changes, *Visuals* screenshots or GIFs for user-facing GUI changes,
   and a compact *Testing* summary table plus key red/green behaviors and what was not run. One body
   per repo. A site workspace's body may link the ace-rs PR; an ace-rs body never names a site
   workspace.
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

## 7. Check site workspaces for Site operators follow-ups

Run this step whenever the ticket changes `ace-rs`, the `ace-rs` PR description includes a
**Site operators** section (`pr-description` skill), and `state.site_workspaces` (from
`$F state TICKET` / `.site-workspaces`) is non-empty.

For each configured site workspace `<site>`:

1. Inspect `<site>`'s files (`compose.yaml`, `bin/check-stack`, overlay YAML, Rust code, or
   Terraform) to see which *Site operators* steps actually apply to it. Skip steps it already
   satisfies or does not use.
2. Classify each remaining change for `<site>` as **tag-independent** or **tag-dependent**:
   - **Tag-independent:** works against `<site>`'s currently pinned `ace-rs` commit without
     `make live`, and passes `<site>`'s checks (including host `make stack-check` when Compose or
     Dockerfiles change, passing `<site>`'s `ace-rs` checkout env var if needed inside a worktree
     that lacks `.env`). Examples: additive Compose fields not rejected by `bin/check-stack`
     against the pinned commit, or additive config prep that works on both old and new tags.
   - **Tag-dependent:** requires the `ace-rs` PR to merge and be tagged first. Examples: bumping
     `Cargo.toml` / `Cargo.lock` to the new `ace-rs` tag, adopting new or changed `ace-app`,
     `ace-sdk`, or `ace-results` APIs, `compose.yaml` or `Dockerfile` changes that `bin/check-stack`
     compares against the pinned `ace-rs` commit, overlay keys rejected under `deny_unknown_fields`
     on the pinned tag, or running `terraform apply` against a new `deploy/aws/` tag.
3. For **tag-independent** changes in `<site>`:
   - Create `<site>`'s worktree with `$F worktree TICKET --repo <site>`, apply the change, and run
     `<site>`'s checks (`$F checks TICKET --repo <site>`, or `$F verify TICKET --repo <site>` alone
     in a site with no root `Cargo.toml`, host `make stack-check` if Compose or Dockerfiles changed,
     and `prepare.py --check --repo <worktree>`).
   - If a check fails only because the change actually needs the unmerged `ace-rs` commit (for
     example, `bin/check-stack` comparing against the pinned `ace-rs` commit), discard only
     `<site>`'s worktree with `$F worktree-remove TICKET --repo <site> --discard` and treat that
     item as tag-dependent below.
   - Otherwise commit cleanly, run `$F base-check TICKET --repo <site>`,
     `$F verify TICKET --repo <site>`, `$F push TICKET --repo <site>`,
     `$F pr-create TICKET --repo <site> --title <title> --body-file <file>` (link the `ace-rs` PR
     URL in `<site>`'s PR body; never mention `<site>` or its PR in `ace-rs`), and label it with
     `$F pr-labels TICKET --repo <site>`.
4. For **tag-dependent** changes in `<site>` (including the tag-dependent portion of a split
   change, such as updating `bin/check-stack` or running `terraform apply` after the tag bump):
   - Write an issue body to a scratch file following `issue-authoring` and `unslop`: link the
     `ace-rs` PR URL (and any sibling `<site>` PR opened above), list the concrete files, keys, and
     commands to run once the `ace-rs` PR merges and is tagged, name the checks to run, and include
     a **Risks** section.
   - File it in `<site>`'s configured issue tracker (for example GitHub or Azure DevOps, from
     `<site>`'s `.factory/config.toml`) with deduplication against the `ace-rs` PR URL:
     ```bash
     $F issue-create --repo <site> --dedupe "<ace-rs PR URL>" \
       --title "<title>" --body-file <file>
     ```
   - `issue-create` dispatches to whichever tracker `<site>` configures (defaulting to a `Task` on
     trackers with work-item types) and refuses `factory:*` state tags; an owner adds
     `factory:ready` once the `ace-rs` tag exists. If `<site>` has no issue tracker configured in
     `.factory/config.toml`, note the tag-dependent follow-up in your final reply to the operator
     instead of failing.
   - Never mention `<site>`, its sibling PR, or the follow-up issue in the public `ace-rs` PR,
     commits, or comments.

## 8. Hand off

Leave the clean, pushed worktree(s) in place so `review` reuses them without recreating the
checkout (remove them with `$F worktree-remove TICKET` only if stopping with `needs-info` or
`needs-human`). Write the handoff JSON with `task: implement` and `next_state: review` (when both
`ace-rs` and a site workspace have open draft PRs, `$F state TICKET` routes `ace-rs` to `review`
first and then each site workspace PR), and validate it with `$F handoff <file>`.
