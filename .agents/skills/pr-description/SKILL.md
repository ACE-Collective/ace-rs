---
name: pr-description
description: Write a clear, scannable PR description for a finished ace-rs bug fix or feature and put it on the PR, through factory.py in a /factory run. Covers plain-English structure, diagrams and tables, before/after performance measurements, GUI screenshots and GIFs (uploaded via factory.py pr-asset), the compact Testing summary, the Site operators section for upgrade steps, the Merge danger section and door label, repo scoping across ace-rs and sibling site workspaces, public vs private detail rules, and the Azure DevOps length limit.
---

# PR descriptions

A finished bug fix or feature gets a Markdown description of the change, one per repo that has a PR. Write for a reviewer deciding whether the change is sound and safe to merge, not as a prose transcription of the diff.

## Where it goes

Write the description to a scratch file and pass it to whatever opens or updates the PR. Do not keep a copy in `local/`: the PR is where the description lives.

- **A `/factory` run:** `factory.py pr-create` or `factory.py pr-body`, which check it for site or vendor detail and put it on the PR. Upload screenshots or GIFs with `factory.py pr-asset`.
- **Outside the factory:** `gh pr create --body-file <file>` for ace-rs after `python3 .agents/skills/factory/scripts/public_text.py --file <file>` finds no site or vendor term in it; `az repos pr create --description` for a site workspace hosted on Azure DevOps.

## Structure and tone

Apply the `unslop` skill to every paragraph, bullet, and table cell: plain words, short sentences, active voice, sentence-case headings, no em dashes, and no filler. Match the length to the change: a small fix needs a few sentences and a verification table, not forced diagrams.

Put sections in this order, omitting optional ones when they do not apply:

1. **Opening line and summary.** Start with `Fixes #N` (for a GitHub issue), followed immediately by 2 to 3 plain-English sentences stating what was wrong or missing, what changed, and any important boundary (such as what intentionally stayed the same). Someone who has not opened the diff should grasp the PR in ten seconds.
2. **Site operators** (only when an operator must act or behavior changes on upgrade).
3. **Merge danger** (always).
4. **How it works** (or **What changed**).
5. **Performance** (when the change targets speed, query count, lock contention, or memory).
6. **Visuals** (when the change alters what analysts see or interact with in the GUI).
7. **Testing** (always).

## How it works

Explain behavior and design, not line-by-line code mechanics.

- **Group by concept or user impact, not by file path.** Skip internal helper names, raw SQL clauses, struct field lists, and `.sqlx/query-<hash>.json` filenames unless an operator or downstream caller must change them. Readers who want exact signatures can open the diff tab.
- **Use tables when structure beats prose.** Before/after comparisons, new routes and permissions, config keys, and multi-case behavior matrices read much faster as tables than as nested bullets.
- **Use Mermaid diagrams when flow matters.** Add a compact `flowchart`, `sequenceDiagram`, or `stateDiagram-v2` diagram when a change alters request flow, batching, lock ordering, or state transitions. On GitHub use fenced ```` ```mermaid ```` blocks; on Azure DevOps use `::: mermaid` ... `:::` blocks. Quote node labels that contain parentheses or brackets. Skip diagrams for straightforward fixes where two sentences are clearer.
- **Collapse secondary detail.** If low-level notes or verbose command output are worth keeping for reference, put them in a `<details><summary>...</summary>` block instead of cluttering the main flow.

## Performance

Whenever a PR improves performance (fewer SQL queries, better query plans, lower lock contention, faster processing, or less memory), include a **Performance** section with real before-and-after measurements comparing the merge-base against the PR head on the same synthetic workload. Never guess or fabricate numbers.

- **Structural numbers:** SQL query or round-trip counts, rows scanned, lock acquisitions, memory allocated, or `EXPLAIN (ANALYZE, BUFFERS)` plan changes.
- **Reproducible timing run:** median latency or throughput across representative input sizes (for example 1, 5, 25, and 50 items) measured in the dev container with warmup runs, presented in a before/after table. Do not commit throwaway benchmark harnesses or add wall-clock assertions to the permanent test suite (AGENTS.md, *Time*).
- **Context and limits:** state the workload, iteration count, and environment, and call out honestly what dominates remaining time or how local container measurements differ from production (such as localhost Postgres versus Aurora over VPC).

## Visuals

Whenever a PR changes what analysts see or interact with in the GUI (new pages or forms, layout changes, graph behavior, visual bug fixes), include a **Visuals** section with screenshots or a short GIF. Skip this section for backend-only GUI changes such as log fields, error handling that does not change rendered output, or server shutdown behavior.

- **What to show:**
  - Changing or fixing an existing screen: before and after screenshots side by side in a Markdown table.
  - Adding a new screen, panel, or form: one clear screenshot showing realistic populated state.
  - Changing interaction, animation, or live updates (dragging nodes, bulk actions, SSE updates): a short GIF (keep it small and focused, under a few seconds).
- **Synthetic data only.** Capture only made-up fixture data (`alice`, `bob`, `example.com`), never real alerts, hostnames, or site names. Reuse the throwaway-database and pinned headless Chromium pattern from `tools/help-screenshots/run` (`compose.yaml --profile e2e` `browser` service) and shrink PNGs with `pngquant`/`oxipng` when available.
- **Uploading assets:**
  - Run `factory.py pr-asset TICKET --repo <name> --file <path> [--name <slug>] [--alt "<description>"]`.
  - For `ace-rs` (GitHub), `pr-asset` uploads the PNG/GIF to the dedicated `pr-assets` pre-release tag (`--latest=false`, zero git history bloat), validates the image header and size, checks the filename and alt text against the public denylist, and returns the stable `![alt](url)` Markdown. You can upload before opening the draft PR.
  - For Azure DevOps site workspaces, `pr-asset` uploads the file as a PR attachment on the open PR. Open the draft PR first, run `pr-asset`, and add the returned Markdown with `pr-body`.
  - Outside `/factory` on GitHub, you can use `factory.py pr-asset` or drag-and-drop the image into the GitHub PR editor.

## Testing

Keep **Testing** scannable and focused on the current state of the branch, not a chronological diary of rework rounds.

- Start with 1 to 3 short bullets naming the key behaviors proved: the test run that failed before the fix and passed after it, plus important edge cases or race tests.
- Summarize the latest verification runs in a compact table (`Check | Scope | Result`) covering every check that ran (`cargo fmt`, `cargo clippy`, `cargo nextest` pass/fail/skipped counts, doctests, `ace-wall-clock`, `tools/sqlx-check`, `bin/check-coexistence`, `terraform test`, `prepare.py --check`, changed-line coverage if measured, or manual/live checks).
- End with a plain **Not run:** line listing checks skipped (for example `make e2e` or x86-64 builds) and why.
- After rework rounds, update the table and behavior bullets to reflect the latest tree rather than appending round-by-round logs. Per-finding red/green proofs belong in the rework reply comment (or inside a collapsed `<details>` block if needed).

## Site operators

Each site runs ace-rs from its own site workspace (pinning ace-rs by git tag), its own overlay YAML, its own container images, and its own AWS Terraform root module instantiating `deploy/aws/`, none of which a merge in ace-rs updates. An operator learns what an upgrade needs by reading the PR. So when a change needs an operator to act, or changes what a site does on upgrade, put **Site operators** right after the opening summary and before **Merge danger**. Never leave it as a footnote at the end, where it gets missed.

It is needed when the change does any of these:

- Changes `compose.yaml`, `compose.lambda-parity.yaml`, or a `Dockerfile` (`docker/ace-rs/`, `docker/scanners/`, `docker/dev/`): adds, removes, or renames a service, image, port, volume, tmpfs, seccomp profile, or `ACE_RS_*` environment variable. A site workspace's `bin/check-stack` checks that its Compose stack matches ace-rs's.
- Changes `deploy/aws/` Terraform variables, outputs, IAM policies, VPC endpoints, ECS task definitions, Lambda configurations, SQS queues, EventBridge rules, or S3 config bucket permissions. Say which variables a site root module must pass or update, and whether `terraform apply` replaces any resource.
- Adds an overlay YAML key a site must set, renames or removes a key, changes a default, or changes validation. The site overlay is deserialized with `deny_unknown_fields`, so a removed or renamed key makes startup fail loudly until the overlay is updated.
- Needs a new environment variable, secret (`env:`, `file:`, `aws-secret:`), S3 config prefix, or external service.
- Changes what a site workspace's Rust code depends on: an `ace-app::App` builder method, an `ace-sdk` trait or type, an `ace-results` struct or enum, or a workspace dependency version. Say what the site workspace has to change, with the old and new form.
- Adds a SQLx migration (`crates/ace-core/migrations/`) that locks a large table or needs a manual step: a backfill, a one-off `ace` CLI command, a cache invalidation, or rebuilding a search index.
- Changes behavior on upgrade with nothing else done: something new that runs, alerts, deletes, remediates, or changes what analysts see.
- Ships a feature that is off by default. Say how to turn it on, and how to try it safely first (a dry run, dev/staging first, or one pool) if there is a way.

To find them, read the diff of `compose.yaml`, `compose.lambda-parity.yaml`, `docker/`, `deploy/aws/`, `crates/ace-core/migrations/`, `crates/ace-sdk/src/overlay.rs` (or any overlay/config structs), `crates/ace-app/`, and `crates/ace-results/`, and ask what a site that changes nothing gets on upgrade.

Write it as numbered steps, in the order an operator does them. For each step, give what to do, where (the file, key, Terraform variable, or command), and what happens if it is skipped. Mark steps that happen by themselves (an additive migration applied at startup) as automatic. Give YAML or Terraform snippets as blocks that can be copied. When the change needs nothing from an operator, leave the section out rather than writing "none". In ace-rs the section stays generic like the rest of the description: "your site overlay", "your Terraform environment", never a site's own names.

## Merge danger

Every description has a **Merge danger** section right after *Site operators* (or after the opening summary when there is none), and every PR carries the label that matches it, `one-way door` or `two-way door`, never both. Adapted from Matt Pocock's `pr` skill (MIT, see `LICENSE`).

```markdown
## Merge danger

- **Door:** two-way. Reverting restores the previous behavior; there is no migration, persisted format, Terraform state, or outbound action change.
- **Blast radius:** <what breaks if the change is wrong: which service, pool, Lambda, alerts, or analysts>
```

A change is a **two-way door** when reverting the PR and redeploying restores the previous behavior with nothing left behind. It is a **one-way door** when any step in it cannot be undone by a revert:

- Deletes, purges, or overwrites data with no other copy: S3 objects, Postgres rows, secrets, or retention cleanup.
- Runs a migration that drops or rewrites data (a dropped column or table, a type change that truncates, an in-place backfill), or that the code before the change cannot run against (a `NOT NULL` column with no default that old inserts omit). A purely additive migration is two-way.
- Writes persisted or wire data the code before the change cannot read, or reads wrongly: an `ace-results` struct or JSON Schema change that breaks old deserializers, an `ace-sdk::wire` (`LeasedTask`, `TaskEnd`) change that breaks a rolling deploy between Fargate core and Lambda pools, or a renamed persisted name (module name, observable kind, directive, disposition, analysis mode). Every root, result, and cache row saved while the change ran stays in the new shape after a revert.
- Changes `deploy/aws/` Terraform in a way that destroys or forces replacement of stateful infrastructure (Aurora cluster, S3 buckets, KMS keys, Secrets Manager secrets, or SQS queues with in-flight work).
- Acts on a system outside ace-rs: remediation, outbound alert actions, mail sent, a ticket filed, or a post to a third-party API. A revert unsends nothing.
- Exposes something: a secret in a log, data on an endpoint without a permission check, or widened pool containment (`RLIMIT_NPROC`, seccomp, Landlock, IAM permissions, VPC egress). It stays exposed after a revert.
- Removes or renames an overlay YAML key (under `deny_unknown_fields`), an `ACE_RS_*` variable, an API field, a CLI flag, or an `ace-app` / `ace-sdk` method that sites change to match. Reverting breaks the sites that already updated.

For a one-way door, the *Door* line names each step that cannot be undone (`file:line`), why it could not be made two-way, and how a site recovers if it goes wrong (a backup or Aurora snapshot to restore, a command to rerun). Before you accept a one-way door, try to make it two-way. These usually work:

- **Expand, then contract.** Add the new column, overlay key, wire field, or Terraform output beside the old one, write both, and read the new one with a fallback. Drop the old one in a later PR, once the new one has run on the sites.
- **Readers before writers.** Ship the code that reads the new `ace-results` or wire format first; the PR that starts writing it follows a release later, so a revert of the writer leaves readers that still understand what it wrote.
- **Quarantine, then purge.** Move or mark instead of deleting, and delete in a later step (a scheduled task, a later release) once nothing has needed it back.
- **Off by default, or dry run first.** Put the new delete, remediation, or outbound action behind an overlay key that defaults off, or behind a dry run that logs what it would do. Turning it off is then a config change, not a revert.
- **Backfill outside the migration.** Keep the migration additive and do the rewrite in an idempotent `ace` CLI command that a site runs and can rerun.
- **Alias the old name.** A renamed overlay key (`#[serde(alias = "...")]`), CLI flag, or API field keeps accepting the old one, with a deprecation warning, for a release.

Some changes stay one-way (purging data is the point of a retention fix). Say so, and keep the irreversible part as small as the change allows.

**Check it again after every review round.** Rework can turn a two-way door into a one-way door, or back. Each `/ace-review` round rates the whole change and says when it disagrees with the PR's label or section. When it does, update both:

- GitHub: `gh pr edit <N> --add-label "one-way door" --remove-label "two-way door"` (the other way round for two-way). In a `/factory` run, `factory.py pr-labels TICKET --repo <name> --add <door>`, plus `--remove <the other door>` when the PR has it.
- Azure DevOps: the same label on the PR, through `factory.py pr-labels` in a `/factory` run or the PR page otherwise.
- The *Merge danger* section, through `factory.py pr-body` in a `/factory` run or `gh pr edit <N> --body-file <file>` otherwise.

## Repo scoping

A change may span ace-rs and one or more sibling site workspaces listed in `.site-workspaces`. PR descriptions are per repo:

- **Write one only for a repo with committable changes.** Check each repo's own status (`git status` in ace-rs and in any site workspace it touches). A repo whose only changes are gitignored or dev-only (`.env`, `site.local/`, `.cargo/config.toml` from `make live`, `CLAUDE.local.md`) has no PR and gets no description.
- **A change confined to one repo** gets one description. **A change that spans both** gets one per repo, each covering only that repo's files. Remember that a site workspace's PR must pin a tagged ace-rs commit (`make pinned`), never a live path override.

## Detail sensitivity

It follows the repo:

- **ace-rs is public.** Never put site, vendor, or customer detail in it: company or site workspace names, site-only vendor names, internal hostnames, AWS account IDs, mailbox addresses, alert UUIDs, or log index names. Make the useful content generic, and ensure any uploaded screenshot or GIF shows only synthetic fixture data. A description of an ace-rs PR never names or links a site workspace's PR. A `/factory` run enforces text checks with each site workspace's `.factory/public-denylist.toml`, but a denylist catches names, not descriptions or pixels, so the rule still applies to everything you write or capture.
- **A site workspace is private.** Site and vendor detail is fine there, but no live customer specifics (real mailbox addresses, alert UUIDs, credentials). Its PR may link to the matching ace-rs PR or tag.

## Length limit for Azure DevOps repos

Site workspaces hosted on Azure DevOps cap a PR description at 4000 characters. Keep each Azure DevOps description under that: tighten the prose and trim detail rather than split it. A GitHub PR in ace-rs has no cap, but should stay easy to scan.
