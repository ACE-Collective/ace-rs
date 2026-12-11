# Task: rework

Address the open findings from the latest `/ace-review` round and any unanswered human comments on
the PR, verify the fixes, push, update the PR body and labels as needed, reply on the PR, and hand
off to `review`.

`$F` is `python3 .agents/skills/factory/scripts/factory.py` run from the ace-rs checkout.

## 1. Read the findings and comments

1. Run `$F state TICKET` and `$F comments TICKET --repo <name>`.
2. From `state.prs`, find the open PR for `<name>` and its `progress.last_review`. Its `bundle`
   names the round under `local/ace-review/<bundle>` in the ace-rs checkout.
3. Read `verified.json`, `summary.json`, and `report.md` in that bundle, plus every human comment in
   `human_comments`.
4. Check `summary.json`'s `chains`. If a chain is 2 or more fixes deep (Step back), stop and consider
   removing the wrong-premise fixes rather than stacking a third fix; if the right direction needs an
   owner's decision, release to `needs-human`.
5. Run `$F worktree TICKET --repo <name>` to get `path`, `head`, `clean`, and `dev_exec`. Confirm
   `clean` is true and `head` matches the PR's `head` (fast-forwarding a clean reused worktree if
   behind `origin/<branch>`).
6. Check `$F base-check TICKET --repo <name>`. Rebase onto `origin/<base>` only if `rebase` is true
   (overlapping files, merge conflicts, or a migration collision), because moving the merge-base
   triggers a full review round. Resolve mechanical conflicts (adjacent test or module additions,
   `Cargo.lock`, `.sqlx/` regeneration, migration renumbering) while keeping both `origin/<base>`'s
   changes and this PR's intent; if rebasing hits a semantic or design conflict with `origin/<base>`,
   abort the rebase (`git rebase --abort`) and release to `needs-human`.

## 2. Fix findings and answer comments

Follow `.agents/skills/ace-review/SKILL.md` step 7 (*Fixing findings*):

- Fix every **act on** finding and every earlier finding still open, plus any finding or change a
  human comment requested.
- Do not fix `P` (pre-existing) findings or design flaws in this branch.
- Fix one finding at a time with the smallest change its *Fix* describes.
- For every bug or test-gap finding, write a test that fails before the fix and passes after it
  (`tdd` skill), recording both runs.
- Record each answered finding in the last round's bundle:
  ```bash
  python3 .agents/skills/ace-review/scripts/findings.py answer <bundle> <id> fixed
  ```
  (or `wrong` / `intentional` with `--note` only when a human comment explicitly ruled it so).
  If a human comment answered pending rule changes (`accepted` or `rejected`), record that too:
  `findings.py answer <bundle> rules accepted|rejected`.
- Run the definition-of-done checks from `implement.md` step 5 for what changed, including
  `prepare.py --check --repo <worktree>` until it is clean.

## 3. Push, update, reply

1. Commit in the worktree (each commit message names which finding id or comment it addresses), run
   `$F verify TICKET --repo <name>` on the final committed tree so the next `/ace-review` round
   reuses the passing checks, then run `$F push TICKET --repo <name>`.
2. Refresh the PR body (`pr-description` skill) to reflect the current tree: update the *Testing*
   verification table and behavior bullets instead of appending round-by-round logs (keep
   per-finding red/green proofs in the reply comment below), refresh *Performance* numbers or
   re-upload *Visuals* via `$F pr-asset` if rework changed timings or rendered UI, and update
   *Site operators* when rework changed what a site must do:
   `$F pr-body TICKET --repo <name> --body-file <file>`.
   If rework on `ace-rs` added or changed a *Site operators* item, run `implement.md` step 7 again
   (updating or opening a tag-independent sibling PR, or filing a tag-dependent follow-up issue in
   the site workspace's configured tracker with `$F issue-create --repo <site> --dedupe "<ace-rs PR URL>"`).
   When the rework changed what kind of change the PR is, what it touches, or moved it through a door
   (a fix that adds or removes an irreversible step), update its labels and *Merge danger* section
   too: `$F pr-labels TICKET --repo <name> --add <label> --remove <label>` (`implement.md`, step 6).
3. Post one reply comment on the PR listing every finding id and human comment and what you did
   (fixed in which commit, or answered and why):
   `$F comment TICKET --repo <name> --kind reply --body-file <file>`.
   The reply marker is what tells `state` and the next review that the comments are answered, so post
   it even when every response was a reply rather than a commit.
4. Leave the clean, pushed worktree in place so the next `review` round reuses it (remove it with
   `$F worktree-remove TICKET` only if stopping with `needs-human`). Write the handoff JSON with
   `task: rework` and `next_state: review`, and validate it with `$F handoff <file>`.
