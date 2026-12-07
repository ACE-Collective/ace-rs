# 0006: Where the analysis tree lives, and how a root's ends are coordinated

Status: partly superseded by `0007-aws-deployment.md`, accepted on 2026-12-05. That record keeps this one's storage conclusion, that the analysis tree stays in Postgres as rows, and relies on it. It settles the deployment questions this record left open: where the core and the pools run, how tasks reach the pools, and which processes connect to Postgres. It also keeps the core deciding under the root's lock, and adds a decider only if the core becomes the bottleneck. Experiments 3, 4 and 6 below are deferred until then. The rest of this record is as it was before 0007, but for follow-up (a)'s outcome, added to its entry.

Before 0007: draft, open. No decision had been made. Phase 1 read the code, the measurements and the issues, and built nothing. Phase 2, the experiments at the end, has begun: experiment 2, a production-shaped load, has run (`docs/measurements/load.md`), and the owner has approved two follow-ups (*What the owner has decided*).

## The question

The owner asked whether a relational database is the right place for the analysis tree, and said a better option should be considered if there is one. DESIGN.md chose "Postgres and an object store, and nothing else that holds state" without a prototype or a measurement, and says so, so this record doesn't treat that choice as settled.

Two questions are tangled in it, and this record separates them:

1. **Storage.** Where a root's observables, results, additions and tasks are kept.
2. **Coordination.** How the decisions that depend on the whole root (eligibility, completion, limits and the rest) stay correct while many tasks of one root end at once.

The measured problem is coordination. `docs/measurements/task-cost.md` (#27, #31, #32) found that a task's end holds its root's row lock while it decides, and that on one large root the lock is held for most of the run. A different store only helps if it coordinates better, so each storage option below is judged by the coordination it allows.

DESIGN.md's line "they don't conflict because each writes its own rows, so the per-root lock goes away" is half true. Module runs of one root do run in parallel on different workers. The core's handling of each end does not: every end locks the root's row (`orchestrator::lock_root_for`) and decides under it.

## 1. The workload

### Tree sizes

| Source | Roots | Observables a root | Tasks a root |
|---|---:|---|---|
| ace-rs's e2e comparison, after `tests/e2e/run --keep` (`root-metrics.md`, before decision 23) | 479 | 9,653 in all, about 20 a root on average | 234,866 in all, about 490 on average |
| The same, after decision 23 cut declined tasks (`root-metrics.md`) | 479 | not recorded | 165,446 in all, about 345 on average |
| The largest e2e roots (`root-metrics.md`, `task-cost.md`) | | `objects.rtf` 182; `many_hosts.pcap` 376 | `objects.rtf` 3,403; `test.jar` 2,473; `many_hosts.pcap` 1,689 |
| The task-cost harness's eight samples (`task-cost.md`) | 8 | | about 140 each |
| One production alert in ace3's public docs (`ace3/docs/GUI_ALERT_PAGE_PERFORMANCE.md`) | 1 | 306 | 1,230 analyses; its `data.json` was 1.9 MB |
| The cap a module's tree read is held to (`ace_sdk::tree`) | | 20,000 | 20,000 results |

### Production's roots

From ace3's production logs: its per-pass metrics records, one for each root and one for each (root, module) in each pass of the engine, over the 7 days to 2026-12-05, and its engine's log of work items over the 19 days its logs keep. ace3 counts a module's executions on a root (`exec_count`), which is the nearest thing ace3 has to ace-rs's tasks: a module runs once for each observable it accepts. The comparison is rough, since ace-rs queues no task a declaration declines and splits some of ace3's modules differently. Below, "module runs" is a root's largest pass, summed over its modules; "time" is the engine's wall time summed over the root's passes, and ace3 analyzes a root serially, in one worker.

| Per root, 7 days | Roots | Observables p50 / p90 / p99 / max | Module runs p50 / p90 / p99 / max | Time p50 / p90 / p99 / max | Passes p50 / p99 / max |
|---|---:|---|---|---|---|
| Roots that never alerted | 1,298,000 | 34 / 47 / 123 / 2,822 | 514 / 883 / 2,652 / 28,253 | 3.8 s / 12.5 s / 54 s / 607 s | 1 / 1 / 2,008 |
| Roots that alerted | 7,926 | 53 / 157 / 850 / 1,604 | 444 / 1,862 / 5,287 / 19,915 | 45 s / 146 s / 641 s / 1,824 s | 13 / 90 / 216 |

How large the large roots are, in the same 7 days:

| Roots with | Never alerted | Alerted |
|---|---:|---:|
| more module runs than `many_hosts.pcap`'s 1,689 tasks | 26,106 (2.0%) | 819 (10.3%) |
| more than `objects.rtf`'s 3,403 | 8,860 (0.7%) | 486 (6.1%) |
| more than 10,000 | 1,541 (0.12%) | 17 (0.2%) |
| more observables than ace3's documented 306-observable alert | 2,759 (0.2%) | 608 (7.7%) |
| more than 1,000 observables | 212 | 60 |
| more than 300 s of analysis | 2,143 | 571 (7.2%) |

What follows from them:

- **About 185,000 roots a day**, and about 1,100 a day that alert at some pass. (DESIGN.md's 80 alerts a day counts something narrower; these are roots in correlation mode at some pass, whatever their disposition.) The alert roots' split by alert type varies widely: a few types have a median above 3,000 module runs, most below 200.
- **A root as large as `many_hosts.pcap` arrives about every 20 seconds**, about 3,800 a day, and one past 10,000 module runs about every 6 minutes. A large root is nearly always running beside small ones.
- **Across roots, ace3 ran 787 million module executions in the 7 days,** about 1,300 a second on average, and 15.7 million in its busiest hour, about 4,350 a second (summed over every pass, so a module counted again in a later pass counts twice). Experiment 2 (`docs/measurements/load.md`) put a production-shaped load on the laptop's stack, and it stopped keeping up at 343 to 379 task ends a second (median 358), about a quarter of that average. The cap was in the core's end path: about half the core's busy connection time was ends waiting for a root's lock, and those waiting ends held the core's connections. Whether the core's 5-connection pool or the lock sets the cap wasn't separated.
- **Most roots never alert,** and in the modes that clean up the core deletes such a root once its pass ends (decision 56), so the tree's tables would take most of 185,000 roots' rows a day in and out again.
- The analysis times of about 600 s at p99 match ace3's cap on a root's analysis time, so the largest roots' times are cut off there.

The dev stack's database was empty when this was written, so no row counts here come from it.

### Writes and concurrency within one root

- A landing writes the task's end, the result, the observables and files the result adds (one upsert and one addition each), detections, the root's counts and the tasks it queues. A result that adds many observables is large: one `pcap_http` landing on `many_hosts.pcap` sent 1,773 statements under the lock before #32 (764 tasks, 107 observables), `pcap_files`' 1,439.
- At the stack's `--slots 8`, up to 36 tasks of one root run at once (8 parser, 8 sandbox, 16 lookup and 4 scanner slots). `many_hosts.pcap`'s 1,689 tasks end in about 5.3 s at the median (`task-cost.md`, *Core pool size after #32*), about 320 ends a second, all on one root.
- While an end waited for a connection, the core's other connections were on average 2.4 (eight samples at once) and 3.5 (`many_hosts.pcap`) waiters on a root's lock (#31). Raising the core's pool from 5 to 10 moved the wait from the pool to the lock and made no run faster (*Core pool size after #32*).
- Before #32, a lookup's landing held the lock for 3.09 ms at the median, of which 0.81 ms was statements executing; each statement cost about 0.09 ms of hold beyond its execution, the round trip and the core's turn. While another end waited, the holder was waiting for the core's next statement 46 to 66% of the time (#27). On `many_hosts.pcap` the holds added up to about 5.4 s of a 7.1 s run.

### A root stays writable for its whole life

A root's analysis is never finished for good. In ace3 an analyst can add an observable to an alert, or a directive to one of its observables, through the alert page's Add Observable form or the API (`POST /api/v2/alerts/observables`, and the observable actions such as render or crawl), and ace3's `request_analyst_analysis` then analyzes the alert again in correlation mode, dispositioned or not.

In ace-rs today:

- **A directive** is added by `Service::add_directives` (`crates/ace-service/src/directives.rs`, PLAN.md decision 31), from the GUI's Add Directive form (`ace_gui::actions`) and `POST /api/alerts/v1/alerts/{id}/observables/{observable}/directives`. It locks the root, updates the observable, and starts a new pass in correlation mode (`Orchestrator::new_pass`), which reruns eligibility over the whole root. It is the only caller of `new_pass` outside the core.
- **A new observable on an existing alert**, ace3's Add Observable form for a value the alert doesn't have, has no ace-rs counterpart yet. When it is ported it will write to the tree and start a pass the same way.
- **Everything else an analyst changes on an old alert** (its disposition, owner, tags on the root, comments, remediation, events, SVS decisions, detection verdicts) is in the root's row or in tables beside the tree, not in the tree's observables and results.

So any design has to take a tree write, and a whole pass of analysis, on a root of any age.

A disposition is a tree write too. Dispositioning an alert cancels its analysis and moves it to the `dispositioned` mode, whose few modules then run (PLAN.md 2.12), as ace3's engine runs a work item in that mode. So every dispositioned alert gets one more pass at its disposition.

How often each happens, from ace3's engine log of work items over the 19 days its logs keep, for the 5,506 roots that had a work item in correlation or dispositioned mode and whose first work item was at least 7 days before the end of the window:

- 5,039 (92%) were dispositioned in the window. The time from a root's first work item to its disposition was 1.0 hour at the median and 8.9 days at p90; 552 roots (10%) were dispositioned more than 7 days after their first work item.
- 7 roots (0.13%) had a correlation work item after their disposition, which is what an analyst's added directive or observable starts. 5 had one more than a day after their first work item, and none more than 3 days after.

So the owner's account holds: an analyst's write to a dispositioned or old alert happens to about one alert in 750, and not at all after 3 days in this window. The disposition's own pass is the common late write: one in ten alerts is dispositioned more than a week after it arrived.

### Reads that need a consistent view of the root

- **Eligibility**, at every landing, over the observables the result touched, or the whole root after a mode change.
- **Completion**: whether the root has any queued, delayed or running task, so that a pass ends exactly once.
- **The hooks**: `pre` rules at each landing, over what it touched; `post` rules over the whole tree, in the hooks task.
- **The automation limit's count** of a type's results and active tasks.
- **A file's analysis path** (decision 15), settled only when no task that could add a nearer path is pending (`tree::pending_above`, `shallowest_pending`).
- **Runs-last modules**: held back until nothing below them is pending (`last_pending_below`, `wake_held_back`).
- **The pass's metrics event**, read in the transaction that completes the pass.

These do not need it and read under READ COMMITTED without the lock: the lease's tree for a module that reads it, the GUI's alert page and its live updates, the API's reads, and the normal form, which is read after the pass ends.

### Queries that cross roots

Eighteen tables hold a foreign key to `analysis.roots`, in eight schemas (`analysis`, `queue`, `cache`, `events`, `search`, `svs` and others). Reads that look across roots, by an observable's `(type, value_hash)` or by other keys:

- the alert list's filters and the Observable Pattern filter (`ace_service::alerts`), commonalities (`ace_service::commonalities`), search (`ace_service::search`, `search.chunks`), events, detections and observable comments;
- the reads modules make of ACE's data (`ace_core::reads`), such as how often a value was seen;
- the analysis cache (`cache.results`), whose hit is written in the same transaction that would have queued the task (decision 26);
- SVS's attribution, coverage and run results; alert routing; the scheduler's cleanup.

Any option that takes the tree out of Postgres has to keep an index of observables in Postgres for these, written in step with the tree.

## 2. Why the root lock exists

Every decision below reads state that another end of the same root changes. Run two such ends at once under READ COMMITTED without the lock and each can miss the other's write. That is write skew: no row is written twice, but a decision is lost. The unique keys on observables (root, type, value), results (root, observable, module) and tasks already prevent duplicates, so the lock isn't there to stop two writers of one row. It is there so that the last end to change a fact sees every other end's change.

| Decision | Invariant it needs | Finer locks | SERIALIZABLE and retry | One decider a root | Optimistic version |
|---|---|---|---|---|---|
| Eligibility, dependencies (decision 30) | Once every end has committed, a dependent module's task exists if and only if its dependencies are settled. Two dependencies of C that end at once must not each see the other still running. | Yes, a lock per observable, since a dependency is on the same observable. | Yes. | Yes. | Yes, per observable. |
| Eligibility, declarations (`takes`) | A task is decided over facts no older than the last change to them; a fact that changes reruns eligibility on its observable. | Mostly. The facts are the observable's own, plus its file's path, role and origins up the tree. A path doesn't change once settled, and decision 69's origins are complete before the hash's tasks are decided. A landing has to lock every observable it touches, in id order. | Yes. | Yes. | Per observable, with the same coverage as a lock. |
| The type step's gate | Nothing else is queued on a file until its type step ends. | Yes, per observable. | Yes. | Yes. | Yes. |
| Completion | Exactly one transaction sees the root with no active task after its last end, and none sees it while another is queuing. | No, not by observable. A per-root counter of active tasks, decremented last, works, but its row lock is held to the commit, which is a short root lock under another name. | Yes, but every pair of ends that both read "any active task" and each end a task conflicts, so near the end of a pass most transactions retry. | Yes. | Same as the counter. |
| The automation limit (`limits`) | A type's results and active tasks never pass the limit. | Yes, with a counter row for each (root, analysis type), updated with `WHERE count < limit`. | Yes. | Yes. | Yes, on the counter row. |
| `pre` hooks and `hooks_due` | A rule over related observables sees each one's facts as of its last landing; the hooks run after the pass's last end. | Only if the rule's reads are known and locked: `hooks::pre` loads a slice of the tree whose extent depends on the rules (#22). | Yes. | Yes. | No better than the locks. |
| A file's analysis path (decision 15) | The path is the shallowest one once nothing nearer the root that could add one is pending; a file held for it is released by the end that clears the last such task. | No. `pending_above` is a predicate over the root's every unfinished task, and the release can be lost: the holder sees task P pending, while P's end looks for held files and doesn't see the hold, which hasn't committed. | Yes; predicate locks on the tasks' index range catch it. | Yes. | No. |
| Runs-last modules (`wake_held_back`) | A held-back task is woken once nothing below it is pending. | No, for the same reason as the path. | Yes. | Yes. | No. |
| A mode change (detection to correlation) | No end decides under the old mode after the change commits; eligibility reruns over the whole root. | Ends take the root in a shared mode and the change takes it exclusively. Postgres row locks have that (`FOR KEY SHARE` against `FOR UPDATE`), or advisory locks. | Yes. | Yes. | Yes, the mode is the version. |
| Cancellation (`cancel_root`) | An end after the cancel queues nothing; a running task is told. | The same shared and exclusive pair. | Yes. | Yes. | Yes. |
| The root's counts and pass (`observables_added`, `pass`, `hooks_due`) | They add up. | These are updates of the root's own row, and an update keeps the row locked until the commit. While every landing writes the root's row, removing the explicit lock removes nothing. The counts would have to move to rows of their own, or be counted when read. | An update of the same row by two serializable transactions fails the second at once, so these would have to move first. | Yes, in one write a batch. | No. |
| The analysis cache's hit (`try_hit`) | A hit lands as the module's result, in the transaction that would have queued it. | Inherits the landing's locks. | Yes. | Yes. | Yes. |

What the table says:

- **Finer locks** cover the per-observable decisions and the limit, and fail on completion, the path, runs-last and the root's own row, which are predicates over the whole root. They would also multiply the lock orders. With one root lock there have already been three deadlocks of order (#34, #48, #54), and three more design flaws are open on the same rule kept by hand (#55, #58, #59). A lock per observable, a counter per type and a shared root lock would be more of the same.
- **SERIALIZABLE with retries** is correct for every row, because Postgres's serializable snapshot isolation detects write skew. Under this workload it turns waiting into aborts: the ends of one root nearly all read the root's active tasks and write tasks, so concurrent ends conflict nearly always, and each retry repeats the whole transaction, statements and round trips included. It helps when conflicts are rare, and #31 measured 2.4 to 3.5 waiters on average. It is still useful as a test oracle: an equivalence test can run ends at SERIALIZABLE and check that no serialization failure means no lost decision.
- **Optimistic versioning** on the root is SERIALIZABLE by hand, with the same retry storm. Per observable, it is no better than per-observable locks.
- **One decider a root** keeps every invariant as it is today, since the decisions are still made one at a time over a consistent root. What it changes is that an end no longer has to make them itself: ends record what happened, and the decider decides for several at once. It is the one model that lowers the cost and keeps today's correctness. Section 3 describes it.

## 3. The options

Each is judged on correctness, throughput on one busy root, the queries across roots, operations (backups, migrations, another stateful service or not), tests, and the cost to change.

### A. Postgres as now: rows, and the root's lock at every end

- **Correctness:** settled and tested; the e2e comparison, `end_statements.rs` and the equivalence tests hold it.
- **One busy root:** about 320 ends a second on `many_hosts.pcap`, with the lock held for most of the run. #32's remaining steps and #36 to #40 shorten the hold, but the shape stays: one end at a time, each paying its own round trips and its own commit. The ends waiting on one root's lock hold the core's connections, and other roots' ends wait for a connection behind them (#31). Under experiment 2's load, a small root that overlapped a large one took about twice as long as one that didn't (a median of 9.1 to 10.4 s against 4.8 to 5.2 s, at one small root a second).
- **Across roots, operations, tests:** the best of all the options. One store, one backup, one migration chain, `TestDb`'s template databases, sqlx's checked queries.
- **Open issues:** #55, #58 and #59 stay design flaws to fix by hand; #36 to #40 are query plans, independent of this choice.
- **Cost to change:** none.

### B. Postgres, with one decider a root

Split a task's end in two.

1. **The record.** The end checks the result (`check_result`, as now, so a pool still hears at once that a result was rejected), ends its task in a state that still counts as active (`landing`), and inserts the envelope into a per-root inbox table. It takes no root lock. It commits and answers the pool.
2. **The decision.** One decider a root at a time takes the root's lock (`FOR NO KEY UPDATE`, as #59 proposes), reads the inbox's pending landings in order, writes each one's result, observables and files (`apply_stored`'s writes), then runs eligibility once over everything they touched, the `pre` hooks, the limit, the path settling, completion and the wake, and commits. It loops until the inbox is empty.

The invariant to keep is that every landing is decided by a decider transaction that starts after the landing commits. A decider that reads an empty inbox and commits can race a landing that commits just after the read, so the decider must look again after its commit, or a landing must mark the root dirty in a way the decider's commit can't miss. Phase 2 has to test this race the way #34's test did, with `pg_locks` and no sleep.

A smaller form tests the same idea first: **combining inside the core**. The core keeps, for each root, the ends waiting for its lock. The end that gets the lock lands the others waiting in the same transaction and answers all of them after the commit. The pool still waits for its answer, the durability is as now, and no table or state changes. It batches only within one core process.

- **Correctness:** the same invariants, decided over the same consistent root. What can differ from deciding end by end is order: which observables an automation limit lets through, the order `pre` rules see landings in, and a cache hit's landing inside eligibility. ace3's order for these depends on its work stack anyway, and the e2e comparison and the equivalence tests decide whether a difference matters.
- **One busy root:** the costs that are per transaction, not per observable, are paid once a batch: the lock, eligibility's read (one `UNION ALL` since #32), the declarations' facts, the `pre` rules' head, completion, the wake, and the commit's WAL flush (0.21 to 0.35 ms at the stamps). The round trips per end fall with them. Ends stop holding the core's connections while they wait, so a large root no longer starves the others. A single task's result reaches the tree one hop later, through the decider.
- **Across roots, operations, tests:** unchanged.
- **Open issues:** #58 goes away, since one function, the decider, takes the root's lock and every write under it. #55's order (object row, then root) is kept in one place. #59 is part of it. #34's and #48's paths take no root lock at the record step.
- **Cost to change:** the combining form is a change to `Api`'s end handling and `land_ending`, about a few days with its tests. The inbox form changes the end's state machine and every test that expects an end to apply synchronously: one to two weeks.

### C. Postgres, with a different layout

- **A materialized path or `ltree`.** The tree is a graph: one observable is unique in its root and can be added by several results, so it has several paths. `ltree` holds one path a row; a row for each (observable, path) is what `analysis.result_additions` already is. It would make the walks up and down (#36, #39, `takes::origins`, the email ancestors) index scans by prefix. It doesn't touch the lock.
- **A closure table** of (ancestor, descendant) pairs makes every walk one indexed read, and writes a row for each ancestor at every addition, more where an observable has several parents. Under the lock it adds writes to every landing to save reads in a few. It doesn't touch the lock.
- **Per-root aggregates** are already there (migration 0097's counts), and they are the root row's hot update in option A. Moved to their own rows, or to a row per landing summed when read, they let the root's row be locked only by the decider (option B) or by nothing but mode changes and cancels (finer locks).

These are fixes for #36 to #40 and for the root row's hot spot, each worth its own issue. None is an answer to the storage question.

### D. A document per root (JSONB, or a blob with index tables)

- **One `jsonb` row a root.** Every landing rewrites the document, and Postgres rewrites a large `jsonb` value whole: ace3's 1.9 MB alert, rewritten at each of its about 1,200 results, is gigabytes of WAL for one root. The document's row lock is the root lock again. Each cross-root query needs index tables kept beside it.
- **A blob in the bucket, with index tables in Postgres,** is ace3's design: `data.json` on disk, a database row per root, and a lock per root held for the whole analysis by one worker. ace-rs left it on purpose (DESIGN.md: lossy bytes, the index out of step with the file, the node-local storage). The alert page's 1.1 s to load ace3's 1.9 MB alert (`GUI_ALERT_PAGE_PERFORMANCE.md`) is that design's read cost. A blob is not a frozen object either: an analyst's directive on an old alert (*A root stays writable*) means fetching it, rewriting it whole at every landing of the new pass, and putting it back, with the bucket holding no lock that orders two writers.

It fixes nothing in section 2 and breaks the cross-root reads, the cache's one transaction and the per-result live updates. Not recommended.

### E. A small database per root, with Postgres for what crosses roots

The pattern: each root gets a database file of its own, written by one owner, and the shared database keeps only what has to be read across roots. It fits ACE's unit well. Every decision in section 2 is about one root; a root is small (megabytes); and one writer per root is the model ace3 already had (an alert lock and a storage directory) and that option B builds inside Postgres. This section works it through for ace-rs.

#### The engine

| Engine | Many small writes from concurrent ends | Recursive reads (walks up and down the tree) | Transactions for eligibility's decisions | Fit |
|---|---|---|---|---|
| **SQLite**, WAL mode | One writer a file, which is what a root needs anyway; a statement in process is a function call, not a round trip | `WITH RECURSIVE`, indexes, JSON functions over the details | Full ACID transactions, rolled back on error | Good |
| **DuckDB** | Built for scans of columns; inserting rows one at a time into column storage is slow, and one process may write a file | Has recursive CTEs | Has transactions | Poor: it fits reading a finished root for analytics, not the write path |
| **An embedded key-value store** (redb, fjall, LMDB) | The fastest writes | None: every walk and every eligibility read becomes Rust code over keys, with the indexes kept by hand | Transactions over keys | Possible, at the price of writing a query layer |

SQLite in WAL mode is the one that fits: it keeps SQL for the reads the core already makes (`eligibility_read`, `takes::held`, the walks in `tree.rs`), and its one-writer rule is the root's lock. sqlx has a SQLite driver with the same compile-time checks, from a second set of offline query data.

#### What goes in the file and what stays in Postgres

- **In the file:** the tree. Observables, results with their details, additions, files and their paths, relationships, directive sources, and a copy of the root's task states, which eligibility reads.
- **In Postgres:** everything that crosses roots or is claimed across roots.
  - The queue: tasks, leases, scans, actions and commands. Pools claim the oldest due task across every root with `FOR UPDATE SKIP LOCKED`, which has to stay in one place. Pools keep talking to the core's API, never to a file, so AGENTS.md's rule that pools hold no database credentials still holds.
  - The root's row and the tables beside it: the alert list, dispositions, owners, comments, events, SVS, detection verdicts, routing, completions.
  - The cache (`cache.results`), search (`search.chunks`), the bucket's holds.
  - A projection of the tree for the cross-root reads: each observable's (root, type, value_hash, value) and tags, each detection, each file's sha256 and path.

Which features read tree data across roots today, and whether a projection serves them:

| Feature | What it reads across roots | A projection is enough? |
|---|---|---|
| Alert list filters, Observable Pattern (`ace_service::alerts`) | observables by (type, value) | Yes |
| Commonalities (`ace_service::commonalities`) | observables shared by a page of alerts | Yes |
| Events, remediation targets, observable comments | observables by value | Yes |
| Detection points, verdicts, SVS attribution and review, routing | detections | Yes |
| Search indexing (`ace_search::documents`) | the whole tree of a completed root | It reads one root; it would read the file |
| Crash reports, the bucket's collector | files by sha256 | Yes |
| A module's reads of ACE's data (`ace_core::reads`) | their own tables (`observable_tags`, the email archive) | Unchanged |

Every root-scoped read (the alert page, its graph, the AI query's reads of one alert, the normal form, metrics) reads the root's file instead.

#### Who writes, and how

- **The writer is a per-root actor in the core process that owns the root.** A tokio task holds the open file and a channel; every end of the root goes into the channel, and the actor applies them one at a time, or several in one SQLite transaction when several are waiting. No lock is taken anywhere: the channel orders the ends, and batching comes free, as in option B.
- **Several `ace serve` replicas** route each root to one owner. A row in Postgres records the root's owner, an epoch and a lease, taken and renewed as a task's lease is. An end that reaches a core that isn't the owner is forwarded to the owner over HTTP. A file lock on shared storage is not an option: SQLite's documentation says WAL mode doesn't work over a network filesystem, and POSIX locks over NFS are unreliable.
- **A crash hands the root to another core** when its lease expires: the new owner takes epoch + 1. The dead node's local disk is gone with it, so the file must be rebuilt from durable state (below). Every Postgres write the owner makes checks its epoch, so a stale owner that comes back fails its next write and drops its copy of the file.

#### Where the files live, given every root stays writable

The owner's account of how analysts work: writes to an alert cluster before its disposition and in its first days, and an observable or directive added to a dispositioned alert, or one more than a few days old, is rare. ace3's production logs agree (*A root stays writable*): about one alert in 750 got an analyst's pass after its disposition, none more than 3 days after it arrived; the disposition's own pass is the common late write, and one alert in ten is dispositioned more than 7 days after it arrived. So the files split into hot and cold, and a write to a cold root takes a slow path.

- **Hot: a root being analyzed, or open, or recent.** Its file is on the owner's local disk, with a snapshot uploaded to the bucket after each pass ends, so a lost node loses only the inbox's tail.
- **Cold: dispositioned and idle for N days, or undispositioned and idle for M days.** From the production numbers, N of 3 to 7 days leaves the slow path to about one alert in 750 or fewer, and M has to sit well past the disposition's p90 of 8.9 days, about 30 days, or the late dispositions (10% after 7 days) each bring a root back. Roots that never alert and are deleted at their end never go cold. The local copy is dropped and the snapshot in the bucket, under a key with a version (`roots/<uuid>/v<n>`), is the root; Postgres records which version is current. Age alone is not the trigger, since an undispositioned alert is still being worked; disposition alone is not either, since analysts act in the days after one.
- **A write to a cold root** (an analyst's directive today, an added observable once that is ported) goes into Postgres first, in the same transaction as its audit row. A core takes ownership, fetches the snapshot, opens it, migrates it if its schema is old, applies the change, runs the pass, and the root is hot again until it goes cold by the same rule. The slow path costs, before the first task is queued: the ownership claim (one Postgres transaction), a bucket GET of the file (a few megabytes for a production-sized alert), the open and the migration check. That is likely 50 to 300 ms on S3, and seconds if the file needs a migration that rebuilds a large table. These are estimates for experiment 6 to measure. Against an analyst's click that starts analysis that runs for seconds or minutes, it is small, and it is paid rarely.
- **A read of a cold root** is far more common than a write, since analysts open old alerts to compare. The GUI fetches the snapshot once to a local read cache keyed by its version and opens it read-only, so the first view of a cold alert on a core costs the GET and the open, and later views cost a local open. A read of a hot root being analyzed goes to its owner, forwarded, since the file is on the owner's disk; the alert page's live updates (Datastar, now fed by `LISTEN` on `ace_rs_results`) come from the owner's actor instead.
- **A root deleted at the end of its pass** (decision 56's cleanup modes, most roots) never gets a snapshot: its file is deleted with it.

#### Keeping the file and Postgres in step

There is no transaction across the two. The design that holds:

1. **The record.** An end is recorded in Postgres first: the task's end and its envelope, in an inbox (option B's). This is what makes an end durable; the pool's answer waits for it.
2. **The decision.** The owner's actor applies inbox entries to the file in one SQLite transaction, which also records, in the file, the Postgres writes that follow (an outbox: the tasks to queue, the projection's rows, the counts, completion) and the last inbox entry applied.
3. **The flush.** The owner sends the outbox to Postgres in one transaction, which checks the epoch and records the last outbox entry sent. Every write is idempotent (tasks on their unique key, the projection by upsert), so after a crash the owner sends again whatever is past that mark.
4. **Durability.** The inbox's entries stay in Postgres until a snapshot that holds them is in the bucket. A file lost with its node is rebuilt from the last snapshot plus the inbox entries after it.

The hard part is step 4's replay. A replay that runs eligibility again under a newer build can decide differently from the run that was lost, and the tasks the lost run already queued are in Postgres. So the replay must apply the decisions that were made, not make them again: the outbox entries that reached Postgres have to be kept as the record of what was decided, and the replay has to reconcile the file with them. That is an event log with snapshots (option G) under this option, and it is where most of the new failure modes are.

The analysis cache keeps its one-transaction property in a different form: the owner reads `cache.results` from Postgres (a read, outside any transaction it needs to share), writes the hit into the file, and the hit's holds go out through the outbox.

#### Operations

- **Backups and point-in-time recovery.** Postgres's PITR, plus versioned snapshots in the bucket that are kept for the retention period. A restore to time T takes Postgres at T and, for each root, the snapshot version Postgres at T names, then replays that root's inbox after it. That works only if no snapshot that Postgres may still name is deleted, and if the bucket's versioning is on.
- **Migrations.** Each file carries its schema version (`PRAGMA user_version`). A file is migrated when it is opened, in a SQLite transaction (SQLite's DDL is transactional; a column change is the table-rebuild pattern). An old root that is never opened is never migrated, so the code carries the file's whole migration chain for as long as such roots exist, or a background job rolls every snapshot forward, a GET and a PUT for each of tens of thousands of files. A read-only open by the GUI migrates its local copy.
- **Size.** A file is about the size of its results' details. ace3's 1.9 MB `data.json` for a 306-observable alert suggests a few megabytes for a large alert; production's median alert has 53 observables and its p99 850. At about 1,100 alert roots a day, a year is about 400,000 files and, at a few megabytes for the large ones, hundreds of gigabytes to a few terabytes in the bucket, which is ordinary for S3. The roots that never alert, about 185,000 a day, are files created and deleted the same minute: an unlink where Postgres deletes their rows from every tree table and vacuums after, which is a point in this option's favor. The e2e roots' sizes as files are not measured (experiment 6).
- **Opening and file handles.** In WAL mode a file is three files (the database, `-wal`, `-shm`), so an open root costs three handles. An LRU of open roots bounds them, with `nofile` set to match. Only roots being analyzed or viewed need to be open. At about 2 roots a second, each open for its seconds of analysis (3.8 s at the median, a minute at p99), that is tens to a few hundred files at once, so several hundred to a thousand handles.
- **Tests.** Each test gets its own file in a temporary directory, which isolates it for free and costs nothing to create. A test of the landing needs a file and a `TestDb` both, and the replay and failover paths need tests of their own, with a stale owner, a lost file and a crash between each step.

#### What it does to the current issues

- **#32, the root lock.** Gone from Postgres. The actor's channel orders a root's ends in memory, and a SQLite statement in process costs microseconds where a Postgres one costs about 0.09 ms of round trip and turn. A landing still sends one Postgres transaction (its record) and the owner one more (the flush), but neither locks the root, and the flush can carry a batch.
- **#34, #48, #54, #55, #58, #59, the lock orders.** No root row lock in Postgres means no cycle through it. #55's object rows still take a lock, with nothing left to order against.
- **#36 to #40, the query plans.** Each file is one root, so there is no `root_id` for statistics to get wrong (#37), and a walk over a few thousand rows is cheap whatever its plan (#36, #39). #38's generic-plan problem goes with it. #40's depth on the task is still worth having.
- **New failure modes.** A crash between the file's commit and the flush (handled by the outbox, if its replay is right); a node lost with files not yet snapshotted (handled by the inbox, if its replay is right); two owners after a lease expires on a live but stalled core (fenced by the epoch); a snapshot upload that fails; a bucket that is slow or down when an old root is reopened, which delays an analyst's request; a node's disk filling; running out of file handles; a GUI request forwarded to an owner that is busy or gone; Postgres and the bucket restored to different moments. One corrupt file hurts one root only, which is better than today.

#### Cost to change

The largest of all the options. `tree.rs`, the orchestrator, `hooks`, `takes`, `type_step`, `normal`, `metrics` and about 20 of `ace-service`'s readers move to SQLite; root ownership, forwarding, the actor, the inbox and outbox, snapshots, replay and the file migrations are new. Months, with the e2e comparison and the 3,000-odd tests to carry through it.

#### Verdict

It is the best of the options at what option B also does, and better at two things B can't do: it removes the round trips of the decisions themselves (about half of a contended hold, #27), and it removes the query-plan problems by construction. It pays for that with two stores and no transaction across them, an ownership and replay protocol that has to be right in every crash, roots that must be fetched before an analyst's request can run, migrations spread over tens of thousands of files, and the largest rewrite.

So it is the right answer if production's large roots are common enough, and large enough, that option B's batched ceiling is too low. If they aren't, B gets the coordination gain inside Postgres for a fraction of the cost. Experiment 6 below tests its one premise, that its per-landing cost is far below Postgres's, before anything is built.

### F. A graph database

The trees are small (hundreds to a few thousand nodes, 20,000 at the cap), and their walks are shallow; Postgres's recursive queries handle them once their plans are fixed (#36, #37). A graph database adds a stateful service, has no coordination model better than locks, has no Rust client as mature as sqlx, and leaves the queue, the cache, search and SVS in Postgres, so every landing writes to two stores as in E. Apache AGE, a graph inside Postgres, keeps one store but adds an extension and queries that sqlx can't check at build time, for walks a recursive query already does. Not recommended.

### G. An event-sourced log with projections

The result envelope already is the delta (docs/decisions/0004), so a root's history is the ordered list of its envelopes. Kept as the record, with the tables as projections built from it:

- It is option B's inbox, kept rather than consumed. B is the coordination half; this adds keeping the log as the source of truth.
- It would allow replaying a root after a fix to eligibility, and an exact equivalence test: replay a root's log end by end and in batches, and compare.
- It costs every result stored twice, and a projection that the GUI reads behind the log. If the tables can be rebuilt from the log, the log needs its own retention, migrations of old envelopes, and a replay that matches the code of the day it ran.
- A root's log never closes. An analyst's directive on an old alert appends a new pass to it (*A root stays writable*), so a snapshot can't be the end of a root's log, only a point to replay from, and old logs can't be archived without a way to bring them back.

Its coordination is option B's. Keeping the log is a separate choice, best made after B shows whether batching pays.

### H. Others considered

- **The landing as a Postgres function.** One call, no round trips under the lock, which #32 named and set aside. Eligibility depends on the catalog, the declarations' matcher and the compiled hook rules, which live in Rust, so only the writes could move, and sqlx doesn't check a function's body.
- **A root's state held in the core's memory while its pass is open,** written through to Postgres. It would remove eligibility's reads, not its writes, and needs root ownership across core processes. It is a later step of option B, not an alternative to it.

### Old roots, by option

A root is never closed for writes, but writes to an old or dispositioned root are rare and reads of it are common. What each option costs for both:

| Option | A read of an old root | The rare write to an old root | Tiering needed? |
|---|---|---|---|
| A, B, C (Postgres rows) | The same as a new root's: indexed reads by `root_id`. The tables grow with every root kept. At about 1,100 alert roots a day, as E is sized, a year keeps about 400,000 alerts. A median alert (53 observables, 444 module runs) is about a thousand tree rows (its tasks, results, observables and additions) and a large one several thousand, so a year is a few hundred million to about a billion rows across the tree's tables. Indexed reads by `root_id` stay cheap at that size; retention's deletes, vacuum and index size are what grow. | The same as a new root's: `add_directives` locks the root and starts a pass. | No second store, but partitioning the tree's tables by age (by the root's month, say) within the first year or two, so that retention drops a partition instead of deleting a month of rows. |
| D (a document per root) | Fetch and parse the whole document: ace3's 1.9 MB alert took about 1.1 s to load. | Fetch, rewrite whole at every landing of the new pass, put back. | Possible: cold documents in the bucket. |
| E (a database per root) | Cold: a bucket GET and an open on the first view on a core, then a local open. Hot: a forward to the owner. | The slow path above: ownership, GET, open, migration check, then the pass. | Yes: hot on the owner's disk, cold in the bucket. |
| F (a graph database) | As the database's own reads. | As a new root's. | No |
| G (an event log) | From the projection, as A; replay only to rebuild. | Appends a pass to the root's log, which never closes. | Possible: old logs to the bucket, brought back to append. |

## 4. Recommendation

ace3's production logs (section 1) change the picture in two ways. Large roots are common: one as large as `many_hosts.pcap` arrives about every 20 seconds, and one alert in ten is that large. And the whole system's rate is about 1,300 module runs a second on average and 4,350 in the busiest hour, across about 2 new roots a second. Experiment 2 found the laptop's stack capped at about 360 task ends a second, in the core's end path. About half the core's busy connection time was ends waiting for a root's lock, on one or two roots at a time, and the waiting ends held the core's connections. Whether the core's 5-connection pool or the lock sets the cap isn't separated yet (follow-up (a)). Postgres had room at the cap; whether it keeps up at production's peak isn't shown.

**Keep the tree in Postgres, as rows, for now.** Option E, a database per root, is the one alternative that could beat it. It fits the unit, removes the lock and the plan problems by construction, and its hot and cold split handles old roots at a cost the production numbers say is paid rarely. Its file-per-root deletes are also cheaper than Postgres's row deletes for the 185,000 roots a day that never alert. But it is the largest change of all, its two stores have no shared transaction, and an E landing still sends Postgres a transaction for its record and its flush, so it doesn't take Postgres off the system-wide write path. D, F and G are not recommended for the reasons in section 3. The query-plan issues (#36 to #40) and the walks are fixed in place, with the layout changes in C where a measurement shows one pays.

**Change the coordination: one decider a root, starting with combining inside the core (option B).** The production numbers and experiment 2 make this likelier to be needed: a large root is nearly always running beside small ones, a small root beside one took about twice as long, and ends waiting for a root's lock hold the core's connections (#31). It keeps every invariant in section 2, since the decisions are still made one at a time over a consistent root. It pays once a batch the costs now paid once an end, which cuts the per-end cost at the system's rate too. It stops a busy root's ends from holding the core's connections. It puts the root's lock in one function, which settles #58 and makes #55 and #59 local. It is also the first half of option E: E's per-root actor is B's decider with the tree moved into a file. Building B first loses nothing if E is chosen later.

**Two alternatives are strong, for different reasons.** Option A, as it is now plus the remaining #32 steps, still wins on one root's latency: about 320 ends a second makes even a 28,000-run root about 90 s of serialized ends, where ace3 takes up to its 600 s cap. Experiment 2 counts against it: a large root doubled the time of the small roots beside it, and the end path capped the system at about a quarter of production's average. It stays in the running only if follow-up (a) shows a bigger pool or a different claim order lifts that cap. Option E wins if Postgres can't sustain the system's rate or its deletes, and experiment 6 shows a landing into a file costs a small fraction of one into Postgres, outbox included.

## What would prove it

Experiment 1, production's sizes and how often old roots are written, is done: section 1 has its numbers. The rest, in order, each step deciding whether the next is worth its cost:

- **Experiment 2: The system's rate, and a large root beside small ones** (on HEAD; falsifies the need for B, and tests Postgres for every option). A load of production's mix on the stack: about 2 new roots a second, most of them a few hundred tasks, with a root of `many_hosts.pcap`'s size every 20 seconds, raised step by step towards 4,350 module runs a second until the core or Postgres stops keeping up. Measure ends a second, each small root's end handling and wall time with and without the large root, the core's connection and lock waits, Postgres's CPU and WAL, and the dead rows left by deleting finished roots. If small roots don't slow beside a large one and the stack keeps up at production's peak, stop at option A. Cost: one to two days, including a load generator over the e2e samples; no change to ace-rs.
  **Done 2026-12-05** (`docs/measurements/load.md`, `tools/task-cost/load`, at v0.7.8-g95 on the laptop's stack). The stack keeps up to about 340 task ends a second and stops at 343 to 379 (median 358 over the nine saturated steps of four collections): about a quarter of production's 1,300 average and a twelfth of its 4,350 peak. What gives first is the core's end path, not Postgres and not the pools. Doubling the parser slots moved the cap about 5% and doubled each parser task's run time; taking the large roots out left the cap where it was. Nothing was CPU-bound (Postgres 1.3 cores, the core 0.55, the stack about 5 of 10). The core's 5 connections spent 44.6 to 48.4% of their busy time waiting for a root's row lock, and the two lock statements were 71 to 73% of the time every statement took. The waits were on one or two roots at a time (1.22 to 1.27 on average in each `pg_locks` sample with a wait), and all 5 connections were busy in only 28 to 34% of samples, so neither the pool nor the lock is shown to set the cap. A candidate cause, not shown: the pools claim the oldest due tasks first (`claim_up_to`), so the slots may run the same few roots' tasks together. Postgres has room at the cap: about 3.5 ms of CPU, 5 KiB of WAL and 8 commits an end. A straight-line projection from those costs gives about 4.6 cores at production's average and 15 at its peak, but the load never got Postgres near that, so whether it keeps up there isn't shown. A small root beside a large one took about twice as long (median 9.1 to 10.4 s against 4.8 to 5.2 alone at one small root a second). Root cleanup and autovacuum kept up. So the storage question doesn't reopen on this evidence, and the end path is the limit; option B is worth building, this load is its test, and follow-up (a) comes first.
- **Follow-up (a): the core's pool against the root lock** (approved by the owner). Experiment 2's load again with the core's pool at 5 and at 10 or more, through the pool-size override of `task-cost.md`'s *Core pool size after #32*, with the pool's acquire wait (`pool-instrumentation.patch`). It records which root each lock wait is on, which experiment 2's samplers didn't (the root row's page and tuple from `pg_locks`, or the root's id in the core's span for the wait), and which roots the running tasks belong to. Cost: one to two days, a measurement-only build.
  An added candidate, which the owner was told of as part of this step and didn't object to, but hasn't explicitly approved: a test of whether claim order causes the bunching. Experiment 2 measured the bunching itself, the waits on 1.22 to 1.27 roots on average; whether oldest-first claiming causes it isn't known. If it does, the running tasks' roots should match the waits' roots, and a temporary claim order that spreads tasks across roots should lift the cap where a bigger pool doesn't.
  **Stopped early 2026-12-05**, when the owner moved to `0007-aws-deployment.md` (`docs/measurements/load.md`, *Follow-up (a)*; 12 collections, 5 of them baselines, and a 13th aborted). The core's pool isn't the cap, and the root lock isn't the main one. With the pool at 10 and at 20 connections, the cap was 371 and 378.5 ends a second at the median, against 362 (354 to 370) at 5, a small rise; the extra connections waited longer on the lock, whose statement's mean rose from 3.8 ms to 9.1 to 17.6 ms. Oldest-first claiming does bunch the work: the parser pool's busiest root held 78 to 79% of its running tasks at the cap. A claim order that spreads tasks over roots cut that to 24 to 25%, halved the lock's share of the core's busy time (46 to 47% down to 23 to 24%) and about halved a small root's latency beside a large one at 1.0 small roots a second (4.8 s at the median against 10.3), but lifted the cap only about 6%, to 385, though above every baseline step. A second core process, in one collection, gave 380, and one of its `root_cleanup` runs deadlocked (#63). The best lead is untested: each pool process keeps one lease request in flight, and the parser pool ran only 5.1 to 6.0 of its 8 slots with 906 to 11,810 of its tasks queued at the median. The pool's acquire wait wasn't measured.
- **Experiment 3: Whether batching saves anything** (falsifies option B; approved by the owner). Replay `many_hosts.pcap`'s landings against a `TestDb` copy of its root, decided one at a time and in batches of 2, 4, 8 and 16, and measure the statements and the time under the lock a landing. If a batch of k costs close to k single landings, because the cost is per touched observable and not per transaction, batching doesn't pay and option B is wrong. The #32 tables suggest about half of a small landing's statements are per transaction, which is the claim this tests. Cost: one to two days, a test-only build.
- **Experiment 6: A landing into a file against a landing into Postgres** (tests option E's premise; runs beside 3, from the same recording). Record `many_hosts.pcap`'s landings from an e2e run, in order: each result with its additions and the tasks it queued. Replay them (a) through the current path, `land_ending` on a `TestDb`, uncontended, and (b) into a SQLite file in WAL mode with the same tables, the same writes and eligibility's reads written for SQLite, taking each landing's decisions from the recording, so the experiment compares the cost of the reads and writes and not a port of the logic. Run (b) with `synchronous = FULL` and `NORMAL`, and add the Postgres transaction an E landing would still send (the record and the flush, batched as the actor would). Report each side's time a landing (median, p99, three runs), and the total. Beside it, cheaply: every e2e root dumped to a file, for the sizes; the cost to open a file cold, to GET the median and the largest from the bucket, and to run a migration that adds a column, for the slow path's cost; and the cost to delete 185,000 roots a day as rows against as files. If (b) plus its Postgres transaction isn't well below experiment 3's batched cost a landing, option E's one advantage over B is gone. Cost: three to five days, mostly writing eligibility's reads for SQLite.
- **Experiment 4: The combining prototype** (not approved yet). Combining inside the core, behind a setting. Measures: `many_hosts.pcap`'s wall time at 8 slots against HEAD's 5.1 to 6.6 s (median 5.3 to 5.7 over 9 to 15 runs); the eight samples at once; the root lock's hold and wait per end and the wait for a connection (`measure --analyze`); experiment 2's load again. Correctness: the e2e comparison with no new unexplained difference, the eligibility and `end_statements` equivalence tests, and the lock-order tests of #34, #48 and #54 unchanged. Cost: three to five days.
- **Experiment 5: The inbox form**, only if 4 pays and the pool's wait for its answer is still a cost. With the race test for a landing committed just after the decider's last read. Cost: one to two weeks.

The experiments keep their numbers from the first draft. Experiment 2 has run; follow-up (a) and experiment 3 are approved and come next. Experiment 6 would run beside 3 if the owner agrees (question 2 below), then 4 and 5. The smallest experiment that could falsify the recommendation is 3. If batching saves nothing per landing, the decider has nothing to offer, and the choice is between option A and option E, which experiment 6 then decides. Experiment 2 didn't reopen the store, since Postgres had room at the cap. It never loaded Postgres near production's peak, though: if, once the cap is lifted, Postgres can't keep up there whatever the coordination, the store is in question again, and E's case is stronger.

## What the owner has decided

- Follow-up (a) goes ahead: separate the core's 5-connection pool from the root lock as the cause of experiment 2's cap (343 to 379 ends a second).
- Experiment 3, the batching replay, goes ahead.
- Experiment 4, building the combining prototype, is not approved yet.

## What the owner decides

1. Whether the tree stays in Postgres as rows for now (recommended), with option E kept open until experiments 3 and 6 report.
2. Whether experiment 6 runs beside 3, and whether experiment 4 follows if follow-up (a) and experiment 3 say batching would lift the cap.
3. If option B goes ahead, whether its order differences from deciding end by end (the automation limit's, the `pre` rules' and a cache hit's) are accepted where the e2e comparison shows none.
4. If option E goes ahead, its cold trigger (dispositioned and idle for 3 to 7 days, or undispositioned and idle for about 30), and the slow path's cost on the rare write to a cold root.
5. Whether DESIGN.md's line on the per-root lock is corrected now, to say that runs are parallel and ends are serialized.

## Not known

- Whether Postgres keeps up with production's rate, about 1,300 module runs a second on average and 4,350 at the busiest hour. Experiment 2's stack stopped at about a quarter of the average, in the core's end path, with Postgres far from its limits; Postgres at production's peak is not shown.
- Whether the core's 5-connection pool or the root lock sets that cap (follow-up (a)). The lock's waits were bunched on one or two roots at a time (1.22 to 1.27 on average); whether oldest-first claiming causes that isn't known (the candidate added to follow-up (a)).
- How ace3's module runs map onto ace-rs's tasks for one root; the production sizes here are ace3's counts.
- Writes to old roots past the 19 days ace3's logs keep.
- How many core processes production would run; combining batches only within one, and option E needs root ownership once there are several.
- What an end costs at production's database size. Every number here is from the laptop's stack, on roots of up to about 3,400 tasks.
- The sizes of roots as SQLite files, and the cost to bring a cold one back (experiment 6).
