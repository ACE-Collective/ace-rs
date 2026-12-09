---
name: pr-description
description: Write the PR description for a finished ace-rs bug fix or feature and put it on the PR, through factory.py in a /factory run. Covers what to include (the Testing section, the Site operators section that calls out what a site must change on upgrade: site workspace Cargo pin, overlay YAML, Terraform variables, container images, manual steps, and the Merge danger section that rates the PR a one-way or two-way door, labels it to match, and is checked again after every /ace-review round), repo scoping across ace-rs and sibling site workspaces, what detail each repo may carry, and the length limit on Azure DevOps PRs.
---

# PR descriptions

A finished bug fix or feature gets a Markdown description of the change, one per repo that has a PR.

## Where it goes

Write it to a scratch file and hand it to whatever opens the PR. Don't keep a copy in `local/`: the PR is where the description lives.

- **A `/factory` run:** `factory.py pr-create` or `factory.py pr-body`, which check it for site or vendor detail and put it on the PR.
- **Outside the factory:** `gh pr create --body-file <file>` for ace-rs, after `python3 .agents/skills/factory/scripts/public_text.py --file <file>` finds no site or vendor term in it; `az repos pr create --description` for a site workspace hosted on Azure DevOps.

## Content

Summarize the problem, the fix, and how it was verified. Match the length to what the change needs: cover the substance without filler sections or redundant summaries. Apply the `unslop` skill.

Every description has a **Testing** section (AGENTS.md, *Tests*): the commands run (`make test`, `make quick`, `bin/check-coexistence`, `terraform test`, `make e2e`, Lambda-parity checks), their pass/fail counts, the run that failed before the fix and passed after it for each behavior, any changed-line coverage measured, and any manual or live stack checks. Say plainly what was not run (for example, `make e2e` or an x86-64 build).

## Site operators

Each site runs ace-rs from its own site workspace (pinning ace-rs by git tag), its own overlay YAML, its own container images, and its own AWS Terraform root module instantiating `deploy/aws/`, none of which a merge in ace-rs updates. An operator learns what an upgrade needs by reading the PR. So when a change needs an operator to act, or changes what a site does on upgrade, the description has a **Site operators** section right after the opening line (`Fixes #N`) and before everything else. Never leave it as a follow-up or a footnote at the end, where it gets missed.

It is needed when the change does any of these:

- Changes `compose.yaml`, `compose.lambda-parity.yaml`, or a `Dockerfile` (`docker/ace-rs/`, `docker/scanners/`, `docker/dev/`): adds, removes or renames a service, image, port, volume, tmpfs, seccomp profile, or `ACE_RS_*` environment variable. A site workspace's `bin/check-stack` checks that its Compose stack matches ace-rs's.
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

Every description has a **Merge danger** section, right after *Site operators* (or after the opening line when there is none), and every PR carries the label that matches it, `one-way door` or `two-way door`, never both. Adapted from Matt Pocock's `pr` skill (MIT, see `LICENSE`).

```markdown
## Merge danger

- **Door:** two-way (revert restores the previous behavior; no migration, persisted format, Terraform state, or outbound action)
- **Blast radius:** <what breaks if the change is wrong: which service, pool, Lambda, alerts, or analysts>
```

A change is a **two-way door** when reverting the PR and redeploying restores the previous behavior with nothing left behind. It is a **one-way door** when any step in it cannot be undone by a revert:

- Deletes, purges, or overwrites data with no other copy: S3 objects, Postgres rows, secrets, or retention cleanup.
- Runs a migration that drops or rewrites data (a dropped column or table, a type change that truncates, an in-place backfill), or that the code before the change can't run against (a `NOT NULL` column with no default that old inserts omit). A purely additive migration is two-way.
- Writes persisted or wire data the code before the change can't read, or reads wrongly: an `ace-results` struct or JSON Schema change that breaks old deserializers, an `ace-sdk::wire` (`LeasedTask`, `TaskEnd`) change that breaks a rolling deploy between Fargate core and Lambda pools, or a renamed persisted name (module name, observable kind, directive, disposition, analysis mode). Every root, result, and cache row saved while the change ran stays in the new shape after a revert.
- Changes `deploy/aws/` Terraform in a way that destroys or forces replacement of stateful infrastructure (Aurora cluster, S3 buckets, KMS keys, Secrets Manager secrets, or SQS queues with in-flight work).
- Acts on a system outside ace-rs: remediation, outbound alert actions, mail sent, a ticket filed, or a post to a third-party API. A revert unsends nothing.
- Exposes something: a secret in a log, data on an endpoint without a permission check, or widened pool containment (`RLIMIT_NPROC`, seccomp, Landlock, IAM permissions, VPC egress). It stays exposed after a revert.
- Removes or renames an overlay YAML key (under `deny_unknown_fields`), an `ACE_RS_*` variable, an API field, a CLI flag, or an `ace-app` / `ace-sdk` method that sites change to match. Reverting breaks the sites that already updated.

For a one-way door, the *Door* line names each step that can't be undone (`file:line`), why it couldn't be made two-way, and how a site recovers if it goes wrong (a backup or Aurora snapshot to restore, a command to rerun). Before you accept a one-way door, try to make it two-way. These usually work:

- **Expand, then contract.** Add the new column, overlay key, wire field, or Terraform output beside the old one, write both and read the new one with a fallback. Drop the old one in a later PR, once the new one has run on the sites.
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

- **ace-rs is public.** Never put site, vendor, or customer detail in it: company or site workspace names, site-only vendor names, internal hostnames, AWS account IDs, mailbox addresses, alert UUIDs, or log index names. Make the useful content generic. A description of an ace-rs PR never names or links a site workspace's PR. A `/factory` run enforces this with each site workspace's `.factory/public-denylist.toml`, but a denylist catches names, not descriptions, so the rule still applies to what you write.
- **A site workspace is private.** Site and vendor detail is fine there, but no live customer specifics (real mailbox addresses, alert UUIDs, credentials). Its PR may link to the matching ace-rs PR or tag.

## Length limit for Azure DevOps repos

Site workspaces hosted on Azure DevOps cap a PR description at 4000 characters. Keep each Azure DevOps description under that: tighten the prose and trim detail rather than split it. A GitHub PR in ace-rs has no cap, but shouldn't ramble.
