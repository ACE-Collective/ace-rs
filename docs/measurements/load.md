# A production-shaped load, stepped up until the stack falls behind

Experiment 2 of `docs/decisions/0006-analysis-tree-storage.md`: can ace-rs on Postgres keep up with production's rate, and what gives first? Production, from ace3's logs (0006, *Production's roots*), is about 2 new roots a second, most of them small, a root as large as `many_hosts.pcap` about every 20 s, about 1,300 module runs a second on average and 4,350 in the busiest hour, and most roots deleted when their pass ends.

Measured on 2026-12-05 on one machine: Docker (Rancher Desktop) on an arm64 Mac, 10 CPUs and 31 GiB, with ace3's stack up and idle and a site's dev stack up and idle on the same VM. ace-rs at `b8ba4958` (v0.7.8-g95), release binaries from the dev container (`make prebuilt`), PostgreSQL 19.0 with the stack's defaults (no tuning, `shared_buffers` 128 MB, a 1 GiB memory limit), the e2e stack's overlay with the analysis cache off. Nothing in the code changed.

## The answer

**On this machine the stack keeps up to about 340 task ends a second and stops there, at 343 to 379 in the nine saturated steps of four collections (median 358).** That is about a quarter of production's average module rate and a twelfth of its busiest hour, counting an ace-rs task as one of ace3's module runs, which is rough (0006 says why).

**What gives first is the core's handling of a task's end, not Postgres and not the pools.** The evidence:

- **More pool slots barely move the cap.** With the parser pool at 16 slots instead of 8 the cap was 358 to 379 ends a second, about 5% above the other collections'. The parser tasks' run time, claim to the end's transaction, doubled from 31 to 61-64 ms, with the module's own `analyze` at 0.4 ms. The slots wait on the core, so twice as many slots wait twice as long and finish at about the same rate.
- **Without large roots the cap is the same.** With no `many_hosts.pcap` at all it was 343 to 353. The large root slows the small roots beside it (below), but it isn't what sets the system's rate.
- **Nothing is CPU-bound.** At the cap Postgres used 1.2 to 1.3 cores, the core 0.55, the parser pool 0.8 to 1.0, and the whole stack about 5 of the VM's 10 CPUs.
- **About half the core's busy connection time is spent waiting for a root's row lock.** In the nine saturated steps, 44.6 to 48.4% of the core's sampled busy connection time was waiting in the two root lock statements. Another 25 to 26% was executing a statement, 17.0 to 19.6% idle in a transaction waiting for the core's next statement, and about 5% flushing WAL at commit. By `pg_stat_statements`, the two root lock statements took 1.5 to 1.7 backend-seconds a second of the core's 5 connections, 71 to 73% of the time every statement took. For each end, Postgres does about 1.8 ms of statement work (1.6 to 1.9), and the end waits about 4.5 ms on the lock besides (4.3 to 4.7).
- **The lock's waiters queue on one or two roots at a time.** Over the 50 ms `pg_locks` samples with a root lock wait, the waiters were queued on 1.22 to 1.27 roots on average. Of those samples, one root was counted in 68 to 73%, two in 24 to 28%, three or more in at most 1%, and none in 2 to 4%: samples whose root lock waits were all on a row's tuple lock, none on a holder's transaction id. The mean is over every sample with a root lock wait, those with none counted included.
- **The queue builds where the tasks are numerous and short.** In every saturated step the backlog was in the parser pool's modules (thousands of tasks, growing 6 to 37 a second), with the sandbox and lookup queues flat.

**So the cap is in the core's end path, and this experiment doesn't show whether the core's pool or the root lock sets it.** A root's ends serialize on its row lock while the holder makes round trips (#27, #31), and the ends waiting for it hold core connections. But all 5 connections were busy in only 28 to 34% of the 5 ms samples, so in most samples an end of another root could have had a connection.

The count of roots above is of the waits on a holder's transaction id. The first waiter for a locked row waits on its holder's transaction and the ones behind it on the row's tuple lock, so each root with a queue has one such wait. `analyze` prints the count. The sampler keeps no row's key, so which roots they were isn't known.

One candidate cause of the bunching, not shown: the pools claim the oldest due tasks first (`claim_up_to`'s `ORDER BY run_after, id` in `crates/ace-core/src/queue.rs`). Once thousands of parser tasks are queued, the slots would run the same few roots' tasks together, and their ends would queue on those roots' locks. That fits both results above: twice the slots doubled each task's run time at about the same ends a second, and without the large roots the cap stayed. If it is the cause, a bigger pool or a second `ace serve` would only lengthen those queues, as *Core pool size after #32* (`task-cost.md`) found on one root. Separating the pool from the lock needs that section's pool-size override build, which changes code for a measurement (*Not measured*).

**Postgres has room at the cap.** There an end cost Postgres about 3.5 ms of CPU (3.4 to 3.7 in the saturated steps, 3.2 to 3.7 over every step after the warm-ups, the deletes, autovacuum and the samplers included), about 5 KiB of WAL and about 8 commits. If those costs stayed the same at higher rates, production's 1,300 ends a second would need about 4.6 cores, 6.3 MiB/s of WAL and 10,000 commits a second, and its 4,350 about 15 cores, 21 MiB/s and 35,000 commits. That is a straight-line projection from the costs at the cap, not a measurement: nothing here loaded Postgres that far, on tables that held 2 minutes of roots in memory. On those terms it looks within one database server's reach, and it is beyond this laptop's VM. The commit count is the figure most likely to matter first on real hardware.

**A large root slows the small roots beside it, about twofold.** At 1.0 small roots a second, a small root that ran while no large root did took 4.8 to 5.2 s at the median and 6.5 to 10.7 s at p99; one that overlapped a large root took 9.1 to 10.4 s and 18.3 to 21.4 s. At 0.5 a second it was 3.5 s and 10.6 to 10.8 alone, 6.3 to 6.9 and 15.3 to 16.3 beside one. A large root took 5.4 s alone (in the calibration, whose output wasn't kept) and 6 to 9 s under the load.

**Root cleanup keeps up and vacuum isn't a problem at these rates.** `root_cleanup` ran each minute in 0.1 to 0.9 s and deleted about 270 task rows a second; the roots in the database stayed level wherever the stack kept up. Dead rows in `queue.tasks` reached about as many as live ones (60,578 dead and 46,395 live at the end of base's 1.0 step), and autovacuum cleaned each tree table about once a minute, about 3 s of work in a 5-minute step. Its workers were busy 2 to 5% of the time.

**What it means for 0006.** The storage question doesn't reopen on this evidence: Postgres's CPU, WAL and IO were far from their limits when the stack stopped keeping up. The core's end path set the limit, at a rate production exceeds, and the root lock's waiters took about half of the core's busy connection time. That supports changing how a root's ends are coordinated (option B) and measuring this load again on its prototype. Which of the core's pool and the root lock sets the cap is the next thing to separate (*Not measured*). Whether Postgres keeps up at production's peak is not shown: the stack never loaded it that far.

## The load

`tools/task-cost/load` drives it, on a stack `tests/e2e/run --keep` left up. It reuses `measure`'s samplers, statement statistics and lock tables.

- **Small roots**, one at a time round a mix of eight samples that raise no alert and make 196 to 348 tasks each in the `analysis` mode: `ace3/email/extra_message_id.email.rfc822`, `ace-rs/web/scripts.html`, `ace-rs/web/session.har`, `ace3/office/demo.odt`, `ace3/email/pdf_attachment.email.rfc822`, `ace-rs/email/lure_pdf_quoted_reference.email.rfc822`, `ace-rs/web/page.mht`, `ace-rs/pcap/truncated.pcap`. The median small root had 222 tasks and 46 observables, the mean 257 and 54. Production's median root has 34 observables and 514 of ace3's module runs; ace-rs's tasks per observable differ from ace3's runs, so the mix sits between the two measures. Most of the sample set raises alerts, so `calibrate` ran 89 candidates once each to find these. That run's output went only to the terminal and wasn't kept; `calibrate` now keeps its table (each sample's tasks, observables, alert, mode and seconds) in `target/task-cost/load/calibrate/LABEL.tsv`.
- **A large root**, `ace-rs/pcap/many_hosts.pcap` (1,689 tasks, 376 observables, no alert), every 20 s whatever the small rate, as production's rate of large roots is.
- **Submitted open-loop** through the JSON API at the schedule's times, from a pool of threads on the host. The API answered in 14 to 21 ms at the median and 33 to 81 ms at p99 in every step, and no submission ran more than 0.01 s late, except two schedule catch-ups after a step's snapshots in the first collection (5 and 7 s).
- **Deleted as production deletes them.** The `analysis` mode cleans up (PLAN.md decision 56). The overlay is the e2e one with `root_cleanup` every minute and a grace of 120 s, in place of 10 minutes and an hour, so the deletes and their dead rows happen inside the run. No root in the mix became an alert, so every root was deleted.
- **The stack's real slots:** 8 parser, 8 sandbox, 16 lookup and 4 scanner slots (`measure --slots 8`), and one collection with 16 parser slots.
- **Steps:** a 60 s warm-up at the first rate, not kept, then each rate for 300 s. A step's ends and statements are over its 300 s, and its latencies, queue and connection samples over its last 240 s. The snapshot after a step takes about 4 s more, and its CPU, WAL and commit rates are over the snapshots' own span, about 304 s. The run stops one step after the first that ends with more than 2,000 tasks queued, then waits for the backlog to drain so every root's end is seen.

```sh
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
make prebuilt
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep      # a new stack, before each collection
tools/task-cost/load calibrate --sample PATH ...                     # each sample alone: tasks, alert
tools/task-cost/load run --label base --rates 0.5 1.0 1.25 1.5 1.75 --hold 300 --locks
tools/task-cost/load run --label p16 --pool-slots parsers=16 --rates 1.0 1.25 1.5 2.0 2.5 --hold 300 --locks
tools/task-cost/load run --label nolarge --large-every 0 --rates 1.0 1.25 1.5 1.75 2.0 --hold 300 --locks
tools/task-cost/load analyze --label base --locks                    # the figures again from the kept data
```

The first collection, `ramp1` (rates 0.5 to 3.5, stopped after 2.0), ran on a stack the calibration had used; the other three each on a new stack. The raw data is under `target/task-cost/load/LABEL/`.

**What it measures, and how.**

- **Ends a second:** the calls of the two statements that end a task (a landing's `WITH ended AS (UPDATE queue.tasks ...)` and the plain `UPDATE queue.tasks SET state = $3 ...`) in `pg_stat_statements`, reset at each step's start and saved at its end, divided by the step's 300 s. A root's tasks counted at its end give the same figure where the stack keeps up and too low a one where it doesn't, so they aren't used for the cap.
- **Latency:** from the root's `created_at` to its last `queue.root_completions` row with no task left active, both on the database's clock, read by a psql sampler each second. A small root is "beside a large root" when its life overlaps a large root's.
- **The queue:** tasks queued, delayed and running by module each second, each module's pool from its running tasks' lease owners.
- **The core's connections and the root lock:** `measure --locks`'s samplers, `pg_stat_activity` each 5 ms and `pg_locks` each 50 ms, analysed by `measure`'s own tables over each step's window. The roots waited on are counted from the `pg_locks` samples (*The answer* says how).
- **CPU:** each container's cgroup `usage_usec` before and after a step. **Postgres:** `pg_stat_database`, the WAL position, `pg_stat_io`, `pg_stat_checkpointer`, the tree's and the queue's tables in `pg_stat_user_tables`, and `scheduler.runs` for `root_cleanup`.

## The figures

Ends a second and the small roots' latency, each step of each collection. Offered tasks are each sample's median tasks times its submissions. "Kept up" means the queue's trend over the window was flat and every root ended within the step.

| Collection | Small roots/s | Offered tasks/s | Ends/s | Kept up | Small root, s, alone p50 / p99 (n) | Beside a large root p50 / p99 (n) |
|---|---:|---:|---:|---|---|---|
| ramp1 | 0.5 | 213 | 219 | yes | 3.46 / 10.57 (54) | 6.91 / 15.34 (66) |
| | 1.0 | 341 | 341 | yes | 4.77 / 10.71 (83) | 9.20 / 21.27 (157) |
| | 1.5 | 470 | 361 | no, +21 tasks/s queued | | 294 / 662, all |
| | 2.0 | 598 | 350 | no, +39 | | 462 / 586, all |
| base | 0.5 | 204 | 213 | yes | 3.48 / 10.76 (46) | 6.31 / 16.32 (73) |
| | 1.0 | 333 | 341 | yes | 5.18 / 10.38 (78) | 10.38 / 21.37 (161) |
| | 1.25 | 404 | 366 | no, +8 | | 91.5 / 226, all |
| | 1.5 | 470 | 353 | no, +22 | | 235 / 340, all |
| p16 (16 parser slots) | 1.0 | 341 | 342 | yes | 4.85 / 6.49 (85) | 9.10 / 18.29 (155) |
| | 1.25 | 404 | 379 | no, +6 | | 61.0 / 119, all |
| | 1.5 | 470 | 372 | no, +19 | | 347 / 648, all |
| | 2.0 | 598 | 358 | no, +37 | | 422 / 547, all |
| nolarge (no large roots) | 1.0 | 257 | 257 | yes | 4.41 / 12.77 (240) | |
| | 1.25 | 320 | 322 | yes | 4.86 / 15.29 (299) | |
| | 1.5 | 385 | 353 | no, +7 | 58.7 / 121 (360) | |
| | 1.75 | 448 | 343 | no, +20 | 208 / 290 (419) | |

Once a step falls behind, every small root overlaps some large root, so its latency is given once.

What the stack did at the cap, each collection's first step that fell behind and the one after, as a range over the two:

| | base | p16 | nolarge |
|---|---|---|---|
| Ends/s | 353–366 | 372–379 | 343–353 |
| Lease requests (claims)/s | 139 | 106–107 | 146–148 |
| Parser tasks running, mean of 8 (16) | 5.3–5.7 | 10.5–10.7 of 16 | 5.7 |
| A parser task's run time, ms (its `analyze`) | 31.1–31.7 (0.4) | 63.1–63.6 (0.5) | 31.5–31.6 (0.5) |
| CPU cores: Postgres; core; parsers; sandbox | 1.29–1.30; 0.55; 0.84–0.89; 1.76–1.85 | 1.27–1.28; 0.55–0.56; 0.92–0.96; 1.78–1.94 | 1.21–1.24; 0.55; 0.81–0.86; 2.12–2.21 |
| The core's connections busy, mean of 5; all 5 busy, share of samples | 3.48–3.49; 32% | 3.49–3.51; 33% | 3.29–3.31; 28% |
| of them waiting on a root's lock, mean | 1.67–1.69 | 1.67 | 1.48–1.49 |
| Roots waited on, mean over the `pg_locks` samples with a root lock wait (those with none counted included) | 1.26–1.27 | 1.23–1.25 | 1.22–1.23 |
| Root lock statements: a second; mean ms; backend-s a second | 414–417; 4.03–4.09; 1.67–1.71 | 431–433; 3.86–3.94; 1.67–1.70 | 408–409; 3.64–3.68; 1.49–1.51 |
| Postgres: WAL MiB/s; commits/s; fsyncs/s | 1.68–1.75; 2,880–2,885; 688–694 | 1.72–1.80; 2,934–2,977; 677–692 | 1.61–1.69; 2,929–2,941; 695–704 |

The parser pool's run time is from the tasks of roots that ended in the window, which is fewer than ran in a step that fell behind; the means are what matter there, not the counts. The 16-slot run doubled the parser tasks running and their run time. Its saturated steps ended 358 to 379 tasks a second, a median of 372 against 353 for the other collections' saturated steps, which spread from 343 to 366.

The root lock's holder, sampled at each wait at the head of its queue (`measure`'s table, base's 1.25 step, 3,919 samples): executing a statement 48%, idle in the transaction waiting for the core 33%, reading the core's next statement 9%, flushing WAL at commit 8%. So the holder spends about two fifths of its hold waiting for or reading the core's next statement; #27 found 46 to 66% waiting for it on one root.

The most expensive statements at the cap (base's 1.25 step, 300 s) were the two root lock statements, 363 s and 149 s of backend time, then `hooks::pre`'s read (30 s), the claim (22 s) and the wake of runs-last tasks (20 s, 119,775 calls). Planning was 96 s of the 706 s total.

## What else the numbers include

- **The samplers.** Every collection ran `measure --locks`'s samplers, a `pg_stat_activity` query each 5 ms and a `pg_locks` query each 50 ms, plus two psql samplers each second, all inside the Postgres container, so their CPU is in Postgres's figure and their commits (about 220 a second) in its count. No collection ran without them, so their effect on the cap isn't measured; `task-cost.md` found the 5 ms samplers add 0.3 to 0.5 s to an 11 s run.
- **The grace.** `root_cleanup` ran with a 120 s grace each minute where production has an hour each 10 minutes, so the tables held about 2 minutes of roots, 30,000 to 150,000 live task rows. Production's would hold an hour of roots, millions of rows, and its plans, cache hit rates and vacuum would differ.
- **The analysis cache was off,** as in the e2e overlay. Production's cache would answer some lookups without a task.
- **The same eight samples over and over.** Every small root's files are already in the bucket, and every observable recurs; cross-root reads such as the counts of a value seen see more repeats than production.
- **The fake vendors.** The lookups go to the stack's replay server. In the first collection it was OOM-killed at its 128 MiB limit during the drain, after the last step's window ended (08:24:08 UTC; the last step ended at 08:19:18), and a first 16-slot collection that ran after it had every DNS, RDAP and Splunk lookup fail and was thrown away. The tool now gives it 1 GiB, and the kept collections had no failed task.
- **Ends, not ace3's runs.** "Ends a second" counts tasks, including declined ones and the core's own ends; ace3's module runs count each module's execution. The comparison with production's rates is rough either way.

## What the machine bounds

The stack used about 5 of the VM's 10 CPUs at the cap, so the laptop's CPU isn't what stopped it, and about the same cap with a third of 16 parser slots idle says the pools' CPU isn't either. What the laptop does bound:

- **Postgres's commit latency.** WAL is flushed to the VM's virtual disk on the Mac's SSD; "flushing WAL at commit" was 5% of the core's busy time and 8% of the lock holder's. A server's disk would change that share, and with it a little of each hold.
- **The round trips.** The core, Postgres and the pools talk over Docker's bridge on one kernel, with every process sharing 10 CPUs with ace3's and a site's idle stacks. A round trip between hosts on a production network is longer, not shorter, so the holds a round trip makes would grow there, not shrink.
- **Postgres's configuration.** The stack's defaults, 128 MB of shared buffers in a 1 GiB container. At these table sizes everything was in memory (no more than 155 blocks read a second); at production's it might not be.
- **One core process with 5 connections.** Production could run several `ace serve` replicas, each with its own pool. Whether that raises the cap depends on whether the waits are spread over many roots or bunched on a few. Here they were on one or two roots at a time, so it may not; it isn't measured.

So the figure that should carry over is the shape: the cap is set by the core's end path, at a rate well below production's, while Postgres has room. The number itself, about 360 ends a second, is this machine's and this pool's, and shouldn't be scaled to production hardware.

## Not measured

- A bigger core pool, or a second `ace serve`, under this load, with the pool's acquire wait (`pool-instrumentation.patch`) and which root each lock wait is on. That separates the pool's 5 connections from the root lock as the cause; it needs the temporary pool-size override of *Core pool size after #32*. The owner approved it as 0006's follow-up (a).
- Whether oldest-first claiming causes the bunching measured above: which roots the running tasks and the lock waits are on, sample by sample, and the cap with a claim order that spreads them. A candidate added to follow-up (a), not yet approved.
- The load without the samplers.
- A production-length grace, and tables of production's size.
- Production's mix of alerts: no root here became an alert, so none was kept or moved to `correlation`.
- Postgres near its own limits: the stack never loaded it that far.
