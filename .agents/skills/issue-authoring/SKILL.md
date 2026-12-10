---
name: issue-authoring
description: Write and file an ace-rs issue, either an ace-rs GitHub issue or an Azure DevOps work item for a site workspace, for a bug, a feature, a design flaw or a pre-existing finding. Covers searching for an existing one, which tracker it goes in, what the body carries (the problem and its evidence, the proposed change, its tests, and a Risks section naming what could break in making the change), the detail a public issue may carry, the title and the labels. Use when asked to file, open, write or draft an issue, ticket or work item in this project, or to write one that /factory can build from.
---

# Issues

An issue says what is wrong or missing, what it costs, what to change, and what could break in changing it. An owner reads it to decide whether the work is worth doing. Once an owner labels it `factory:ready`, `/factory` builds from it with no one to ask, and sends it back as `factory:needs-info` when it leaves a decision open (`factory/tasks/implement.md`, step 2). Write it so it can be built from the text alone.

## Before writing

- **Search for an existing one**, open and closed: `gh issue list --repo ACE-Collective/ace-rs --state all --search "<terms>"`, and `gh issue list --repo ACE-Collective/ace-rs --label "design flaw" --state all` for a flaw. A closed issue was either fixed or decided against, and filing it again reopens that decision. When one exists, tell the user and offer a comment on it instead.
- **Read the code it is about.** Cite `file:line`, the crate and function, the text of the log record. When running something would settle a claim (a repro, a query, a test, a log search), run it. An issue built on guesses gets sent back for more information, or gets the wrong thing built.
- **Read the relevant design docs:** `DESIGN.md`, `PLAN.md`'s *Decisions*, `docs/decisions/` (especially `0004-analysis-cache.md`, `0006-analysis-tree-storage.md`, `0007-aws-deployment.md`), and `docs/acceptance.md` for ace3 ports. Most of the risks come from there.

## Where it goes

The tracker follows the code:

- A change to ace-rs (any crate, Docker image, `deploy/aws/` Terraform module, or tool in this repository) is an issue in `ACE-Collective/ace-rs`.
- A change to a site workspace's own code (discovered through `.site-workspaces`) is a work item in that repo's Azure DevOps project, named under `azure_devops` in its `.factory/config.toml`.
- A flaw in ace-rs found through a site workspace is an issue in `ACE-Collective/ace-rs`, written in ace-rs's terms.
- A change that needs both is an `ACE-Collective/ace-rs` issue for the generic extension point (`ace-app::App`, `ace-sdk`, `deploy/aws/` variable), plus a work item for the site workspace that links to it. The ace-rs issue never names or links the site workspace or its work item.

Show the user the title, labels and body, and file once they approve, unless they told you to file it directly. To file:

- **ace-rs:** write the body to a scratch file, then `python3 .agents/skills/factory/scripts/factory.py issue-create --title <title> --body-file <file> --label <label> ...`. It checks the title and body against every site workspace's denylist, refuses when one is missing (if `.site-workspaces` lists a workspace), and files the issue only when nothing matched. Never file with `gh issue create` directly when a site workspace is configured, because that skips the check. On a refusal, reword the text generically, never the denylist.
- **Site workspace:** write the Markdown body to a scratch file and run `python3 .agents/skills/factory/scripts/factory.py issue-create --repo <site> [--dedupe <term>] [--type <Task|Bug>] --title <title> --body-file <file>`. It files in whichever tracker `<site>`'s `.factory/config.toml` configures (GitHub via `[github]` or Azure DevOps via `[azure_devops]`) and refuses `factory:*` state tags. On Azure DevOps it converts Markdown paragraphs to HTML, tags the item `factory:backlog` and `<site>`, and defaults `--type` to `Task` (`/factory` uses `Bug` for review defects and `Task` for tag-dependent site follow-ups); you can also call `az boards work-item create --project <project> --type <type> --title <title> --description <html>` directly.
- **In a `/factory` run:** `file-backlog` builds each body from the review's finding or flaw, with the reviewer's `risks` as its Risks (`ace-review/rubric.md`). An entry in `$B/backlog.json` may carry `title` and `body` to replace them (`factory/tasks/review.md`, *File the backlog*). Write those with this skill, Risks included.

## The body

In this order. Give each part a heading once the issue runs past a few paragraphs.

1. **The problem**, as the opening paragraph with no heading. Say what happens, where, and what it costs in the terms of AGENTS.md's *Engineering values*: downtime, an alert that never fires, a failure nobody hears about, a production failure the logs can't explain, untested code, an analyst waiting. Give numbers where you have them.
2. **Evidence.** The `file:line` references, crate names, and log records. For a bug, give the repro: the command or input, what happened, what should have happened, and the commit or tag it was seen on. For a regression, give the commit or tag it started in when you know it.
3. **Proposed change.** Make it specific enough to build: the overlay YAML key or `ACE_RS_*` variable with its type and default, the crates and functions that change, the behavior in each case. Settle every decision a builder would otherwise guess at. One you can't settle goes under **Open questions**, each with its options, and then the issue isn't ready for `/factory` until an owner answers it. Say what must stay the same when someone could reasonably change it.
4. **Tests.** The behaviors to test, failure paths included. For a bug, name the test that fails before the fix (`tdd` skill). For a port change, name the reference dump or `differences.md` row (`docs/acceptance.md`).
5. **Risks.** See below.
6. **Out of scope**, when there is any: what you noticed that belongs in another issue.

A small issue, such as a missing error chain in a log record, takes a few lines: the problem, where it is, the fix, the risks. Leave out sections that would be empty, except Risks, which every issue has.

## Risks

The Risks section names what could break, or get worse, because of the proposed change. The cost of leaving the problem alone goes in the problem statement, not here.

Each risk opens with its level and whether anything guards it, then says:

- what breaks and for whom (which Fargate service, Lambda pool, scheduled task, alert, or analyst);
- what triggers it and how often that happens, in words;
- how anyone would find out, or that nobody would;
- what guards against it: a test, a default that keeps today's behavior, a compile-time or sqlx check, a check to run before merging. When nothing does, the risk is **unguarded**: say so in its opening and why that is acceptable.

The level rates the harm if it happens, not how likely it is. Likelihood goes in the text, where a reader can check it.

- **High:** blocker-class harm by `ace-review/rubric.md`'s *Severity*. A service or pool goes down, hangs, or can't restart; data is lost or corrupted; a live Postgres table locks; an event that should alert is dropped; a failure is hidden from operators; a security or containment hole opens.
- **Medium:** a wrong result, a broken failure path, or a performance regression, with limited blast radius, that a test, a log record, or a monitor would show.
- **Low:** extra work, noise, or inconvenience, and no wrong result.

List them high first. A high risk that is unguarded is the one an owner has to see, so never soften its level because it seems unlikely. Check the change against each of these, and write up only what applies:

- **Running services and pools.** A Fargate service's (`core`, `web`, `ai`) or Lambda pool's (`parsers`, `sandbox`, `lookups`, `actions`, `scanners`, `commands`, `scheduler`) start, run, or stop path, a lock, a wait, or a lease renewal. During a rolling deploy, Fargate core and Lambda pools run different versions at once, so old and new code share `ace-sdk::wire` (`LeasedTask`, `TaskEnd`), Postgres rows, SQS payloads, and S3 objects.
- **Stored data and schemas.** Saved roots, observables, analysis results, and cache rows load through the new code, so new fields in `ace-results` are optional with defaults on read and still pass JSON Schema checks. A persisted name (module name, observable kind, directive, disposition, analysis mode) is never renamed silently.
- **Database and migrations.** A migration's lock or full-table rewrite on a large live Postgres or Aurora table, an edited applied migration (sqlx rejects checksum drift), partitioned tables (`analysis_cache_partitions`, `email_archive_partitions`), an unbatched update or delete, or a lock order that deadlocks against an existing transaction.
- **Detection and cache.** Whether the change can drop an event that should alert: a filter, exclusion, or suppression; a cached answer read after the module's output or external data changed without a version bump (`docs/decisions/0004-analysis-cache.md`); a module no longer eligible in some analysis mode.
- **Configuration and AWS deployment.** The overlay YAML uses `deny_unknown_fields`, so removing or renaming a key breaks startup at every site until its overlay or S3 config updates. A changed default changes behavior on the next deploy. A change to `deploy/aws/` Terraform (IAM, VPC endpoints, DNS Firewall, Lambda Firecracker limits such as read-only rootfs, no `/dev/shm` writes, or blocked syscalls like `openat2`) can break deployments that passed local Compose unless tested under Lambda parity (`compose.lambda-parity.yaml`).
- **Performance and memory.** New work per request or GUI render (e.g., extra DB queries in `Layout`), an N+1 query, OFFSET paging, or unbounded memory growth inside a fixed-memory Lambda container.
- **Security and containment.** Permission checks in `ace-service`, SQL binds, Askama HTML escaping, secrets reaching logs or S3, path traversal in parsers/archives, or widening pool containment (`RLIMIT_NPROC=0`, seccomp, Landlock, isolated VPC, per-task report tokens).
- **Callers.** Site workspaces that build on `ace-app::App`, `ace-sdk`, `ace-results`, or `deploy/aws/` Terraform (search workspaces in `.site-workspaces` explicitly), JSON API clients, and CLI scripts.
- **Rollback.** Whether reverting the PR undoes the change: a migration that drops or rewrites data, rows written in a shape old code can't deserialize, or stateful Terraform replacement.

When nothing applies, say in one sentence why the change can't break anything, with the level **None** ("**None.** Changes one tracing field name in `ace-core`; no behavior or schema changes."), not a bare "None".

```markdown
## Risks

- **High, unguarded.** A site that sets `poll_interval_seconds` below its S3 config round-trip time keeps `core` from finishing a poll before the next timeout. It takes an operator lowering the setting below the default, and nothing validates the value against network latency. That is acceptable because the failure is loud: `core` logs an ERROR with the bucket, key, and timeout on every failed poll while keeping the last good config loaded.
- **Medium.** A site that raises `poll_interval_seconds` waits longer for an overlay or signature update to take effect. It happens only at a site that changes the setting. *Guard:* the default stays 60 seconds, matching `ACE_RS_CONFIG_POLL_SECONDS`, and the field's doc comment states the trade-off.
```

## Detail

The rules are the `pr-description` skill's *Detail sensitivity*. ace-rs is public: no site or site-only vendor names, internal hostnames, AWS account IDs, mailbox addresses, alert UUIDs, Message-IDs, or log index names. Describe production evidence generically ("one dev AWS deployment") and keep the numbers. `public_text.py` catches names on the denylist, not descriptions, so the rule also binds what you write. A site workspace work item may carry site detail but no live customer specifics or credentials.

## Title and labels

The title names the defect or the behavior wanted, in sentence case with no prefix: "Log bounded stdout and stderr tails when a local scanner times out", "Add an on-demand trigger for scheduled tasks".

Labels are only those the repo has (`gh label list --repo ACE-Collective/ace-rs`): the kind (`bug`, `enhancement`, `refactoring`, `documentation`), each area it touches (`logging`, `performance`, `tests`, `GUI`, `security`, `DevEx`), `design flaw` for an issue that describes one, and `breaking change` when the proposed change removes or renames an overlay key, an API field, a CLI option, or a Terraform variable. Never add a `factory:*` label. Those labels hold the ticket's state, and only an owner adds `factory:ready`. The one exception is the `factory:ready` that `/factory retro` puts on its own issue (`factory/tasks/retro.md`, *Propose*), which its next step claims.

Apply the `unslop` skill to the title and body.
