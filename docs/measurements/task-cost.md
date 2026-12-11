# What a task costs before and after its module runs (issue #10)

`module-timings.md` found that a parser task holds a pool slot for about 8 ms and uses 3.5 ms of CPU before its module does anything, and that `lure_url_analyzer` held a slot for 12 ms a run while its `analyze` took 0.04 ms. This breaks that time into its stages, for a parser task, a lookup task and `lure_url_analyzer`, and lists what could be cut. Nothing in the code changed: the stages were timed with temporary instrumentation, kept as a patch (`tools/task-cost/instrumentation.patch`) and taken out again. `task-start.md` measured the task process alone, from a shell, before a task process built only its own module; this measures it inside a running stack, with the lease and the end around it.

The owner chose four cuts from this, each an issue: non-PIE or packed relocations (#21, measured and declined: PIE kept), a narrower load for `hooks::pre` (#22), the slot freed before the end is answered (#23, measured and dropped: the runs wait on the core's end handling, not the slots) and pre-spawned processes (#24, measured and dropped: a parser task's latency fell at one slot, and no run was faster or cheaper, at one slot or at 8). This doc and its harness are their baseline. **Each cut is measured as this was: on the instrumented build, with `tools/task-cost/measure`, three kept runs and a warm-up, against the `marked` figures below.** The stages it moves are named under each candidate.

Measured on 2026-12-02 on one machine: Docker (Rancher Desktop) on an arm64 Mac, 10 CPUs and 31 GiB, with ace3's stack up but given no work and a site's dev stack on the same VM (its pools were in a restart loop the whole time). Release binaries from the dev container (`make prebuilt`) in the stack's images, the e2e stack's overlay and one-rule ruleset, every pool at one slot. ace-rs at `df0cb82e`.

## The short answer

Means add up to the total, and medians don't. Below, a figure is a mean unless it says median.

A parser task that declines holds its slot for 11.1 ms on average, from its claim to the slot given back to the pool's lease loop (median 11.14 ms). Its process accounts for 4.7 ms of that, and 3.7 ms of the process is starting and ending it: fork and exec 0.65 ms, the dynamic loader 2.60 ms, exit and reap 0.50 ms. Containment (rlimits, Landlock, the seccomp filter) takes 0.10 ms, and the module's own run 0.38 ms. The core adds 5.1 ms: the claim 0.70 ms, the lease's decision 1.60 ms, and handling the task's end 2.80 ms. Fetching the file from the bucket takes 0.62 ms.

`run_seconds`, the "slot" figure `module-timings.md` used, stops when the core starts the end's transaction. It leaves out most of the end's handling, which the pool waits for before it frees the slot. For a task that stores a result, that handling is the largest stage: 8.6 ms for a parser task and 5.7 ms for a lookup.

`lure_url_analyzer` now runs only on files with an email's analysis, 5 a run here, where it used to run on every file. It holds its slot for 26.3 ms. Of that, the core's lease decision is 5.9 ms (reading the root's tree 3.4 ms, the runs-last check 1.2 ms), the end's handling 8.1 ms, `analyze` 3.0 ms, fetching the file and the email's body parts 2.4 ms, and the process floor about 4.6 ms. Waiting while its run-last task was held back is not part of it, because each hold gives the claim back and the run is counted from the last claim. The old 12 ms, on files with no email, would have been mostly the tree read at the lease plus the process floor. That was removed when the module got its declaration (`module-timings.md`, *ace-rs after the second measurement's fixes*).

## The harness

`tools/task-cost/measure` runs `ace compare --jobs 1` over eight fixed small samples, one run first that isn't kept, then three kept runs. The samples are five emails (`ace-rs/email/lure_button`, `lure_attachment`; `ace3/email/pdf_attachment`, `smtp`, `o365_journaled`), a PDF (`ace3/pdf/Payment_Advice.pdf`), a Word document (`ace3/office/doc.docx`) and an HTML page (`ace-rs/html/html2text_markup.html`).

Before it collects, it:
- clears the label's directory;
- with `--build`, builds the core's and every pool's image, `scanners` too, from `target/prebuilt`;
- recreates the core and the pools with one slot each (with `--slots N`, N for the parser and sandbox pools, 16 for the lookup pool and 4 for the scanners) and `ACE_RS_LOG=info,ace_lease=debug`, and refuses to run when a pool container's `ACE_RS_CONCURRENCY` is anything but that.

A run with a failed or absent sample, or a task that isn't done, stops it. For each run it keeps the logs from five seconds before the run, each task's row (`run_seconds`, `analyze_seconds`, `cpu_seconds`) and each container's cgroup CPU, under `target/task-cost/LABEL/run-N`.

```sh
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
make prebuilt
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep   # a new stack
tools/task-cost/measure --label head --runs 3 --build --modules

git apply tools/task-cost/instrumentation.patch
make prebuilt
git apply -R tools/task-cost/instrumentation.patch
tools/task-cost/measure --label marked --runs 3 --build --modules

tools/task-cost/measure --label head --analyze --pools-from marked
```

**What a run is.** Every run of both builds had 1,136 tasks and took 27.6 to 29.9 s in `ace compare`. The tables count each task that is done with exactly one run, 1,092 a run:

| Class | A run |
|---|---:|
| Parser, declined | 230 |
| Parser, with a result | 161 |
| `lure_url_analyzer` | 5 |
| Sandbox, declined | 29 |
| Sandbox, with a result | 18 |
| Lookup | 603 |
| Ended by the core with no pool (`file_type` on a kept type, the hooks task) | 46 |

The 44 a run left out ran twice: `proxy_domain_splunk` 38 (it delays once for its search), `core_hooks` 5 and `javascript_deobfuscation` 1. A task's second run starts at its second claim, so its stages would mix two runs.

**The instrumentation.** The patch adds, at debug under the `ace_lease` target:
- one event for each task from the supervisor (`run_task_process`);
- one from the task process (`task_process::main`, `containment::contain`, the binary's `main` and `App::pool_main`);
- one from a lookup's run (`run_in_process`);
- one from the core's end handler;
- one when the lease loop gets the task's slot back;
- three fields on the lease events that already exist: when each claimed task was decided, and when each request was sent and answered, with its tasks' ids.

Each stamp is from the realtime clock (`taskcost::realtime_us`). Every container on the Docker VM reads that clock from one kernel, so the core's, the supervisor's and the task process's stamps line up on one timeline. A stage is the difference between two stamps.

**The stages sum by construction.** From the core's decision of a task (`decided_at`, with the claim's own time before it) to the slot given back, each stage starts at the stamp where the one before it ends. So their means add up to the measured total: 11.106 ms of stages against a total of 11.114 ms for a declined parser task. What the sum shows is that no stage is missing between the stamps. It does not show that the stamps are placed right. After the slot is given back, the time until the pool's next lease request is measured too, as a separate stage, "after": 0.03 ms. The slot stamp is there for #23, which would have moved the boundary between the end's stages and the slot's release (*The slot given back before the end (#23, dropped)*).

**What the instrumentation costs.** The two builds' totals per run, three runs each. HEAD ran first, on a new stack, and the instrumented build after it, on the same stack:

| | HEAD | Instrumented |
|---|---|---|
| `ace compare`, seconds (the sum of the samples' seconds is the same, at one job) | 29.2, 29.1, 27.6 | 29.9, 27.6, 28.1 |
| The run's median `run_seconds` over the counted tasks, ms | 3.07, 2.72, 2.52 | 2.64, 2.63, 2.64 |
| The run's summed `run_seconds`, s | 13.23, 12.69, 12.77 | 12.86, 13.04, 12.94 |
| Per module, median `run_seconds` over the three runs, ms: `site_tagger`, `yara_scanner_v3_4`, `archive`, `url_extraction`, `observable_detection` | 5.68, 9.22, 8.92, 8.57, 1.71 | 5.94, 9.24, 8.81, 8.39, 1.70 |
| Per module, median `cpu_seconds`, ms: `site_tagger`, `yara_scanner_v3_4` | 3.90, 4.71 | 4.11, 4.87 |

`ace compare`'s wall time covers every end as well as every run, since each sample is one root at a time. Its ranges overlap. So the instrumentation changes neither the time a run takes nor its `run_seconds` beyond the spread between runs. A task process's CPU is about 0.15 to 0.2 ms higher with the instrumentation, which writes one event of about 1 KB from the process. **The CPU figures below are from the instrumented build** and carry that.

## A parser task that declines

690 tasks over the three runs (230 a run), each with one run and ended `skipped`. 207 of each run's 230 were `yara_scanner_v3_4`, `site_tagger`, `xlmdeobfuscator` and `idna_analyzer`. All times are in milliseconds. The median is over all 690 tasks, the range is that of the three runs' medians, and the mean column is the one that adds up.

| Stage | Median | Runs' medians | Mean |
|---|---:|---|---:|
| **Core: the claim statement** | 0.65 | 0.64 to 0.66 | 0.70 |
| **Core: the lease's decision** | 1.44 | 1.39 to 1.45 | 1.60 |
| of it, the file's path, its record and download URL | 0.72 | 0.71 to 0.74 | 0.67 |
| of it, what the task reads (dependency results, lists) | 0.53 | 0.52 to 0.54 | 0.54 |
| of it, the runs-last check and the path hold | 0.12 | | 0.40 |
| Core to pool: the answer sent and read | 0.16 | 0.16 to 0.16 | 0.17 |
| Pool: the task started, its lease keeper, its directory, permissions, the request built | 0.14 | | 0.16 |
| **Pool: the input fetched from the bucket** | 0.76 | 0.75 to 0.79 | 0.62 |
| **Process: fork and exec** (until `spawn` returns) | 0.60 | 0.59 to 0.61 | 0.65 |
| **Process: the dynamic loader, until `main`** | 2.62 | 2.60 to 2.64 | 2.60 |
| Process: `ace::app()`, the types, roles and type tests installed, logging set up | 0.18 | | 0.19 |
| Process: the request read and parsed, secrets, the module built (`init`) | 0.10 | | 0.24 |
| Process: containment: thread count, rlimits, `no_new_privs`, Landlock, seccomp | 0.10 | | 0.10 |
| of it, the seccomp filter | 0.06 | 0.06 to 0.06 | 0.07 |
| of it, Landlock | 0.02 | | 0.02 |
| Process: the `contained:` line | 0.01 | | 0.01 |
| Process: the module run: its declaration checked, `analyze` | 0.23 | 0.23 to 0.24 | 0.38 |
| of it, `analyze` as the module timed it | 0.19 | 0.19 to 0.20 | 0.35 |
| Process: the reply serialized and written | 0.01 | | 0.01 |
| **Process: exit, until the supervisor reaps it** | 0.47 | 0.47 to 0.48 | 0.50 |
| Pool: pipes drained, the end read, cache probes | 0.02 | | 0.03 |
| Pool to core: the end request sent and read | 0.15 | 0.14 to 0.15 | 0.15 |
| **Core: the end handled** | 1.97 | 1.77 to 2.10 | 2.80 |
| Core to pool: the end answered | 0.08 | | 0.09 |
| Pool: the task's directory removed | 0.05 | | 0.05 |
| Pool: the slot given back to the lease loop | 0.06 | 0.06 to 0.06 | 0.06 |
| **From the claim to the slot given back** | **11.14** | **11.02 to 11.33** | **11.11** |
| After: the slot idle until the pool's next lease request | 0.03 | 0.03 to 0.03 | 0.03 |
| `run_seconds` (from the claim to the end's transaction) | 8.09 | 7.97 to 8.22 | 8.15 |
| `cpu_seconds` (the task process's user and system time) | 4.26 | 4.22 to 4.30 | 4.32 |
| The process from spawn to reap | 4.62 | 4.58 to 4.64 | 4.68 |
| The lease request's round trip, as the pool saw it | 3.33 | 3.31 to 3.38 | |

The request's round trip (3.33 ms) is 1.1 ms more than the claim, the decision and the answer together. That 1.1 ms covers the request reaching the core, and an empty claim followed by a wait for a wakeup when the pool asked before its next task was due. It wasn't split further. It falls before the claim, so it is outside the total above, though the slot is held while it runs.

**Every class, from the claim to the slot given back** (medians, with the three runs' medians' range):

| | Tasks | Claim to slot given back | `run_seconds` | The end handled | Process spawn to reap | `cpu_seconds` |
|---|---:|---|---|---|---|---|
| Parser, declined | 690 | 11.14 (11.02 to 11.33) | 8.09 (7.97 to 8.22) | 1.97 (1.77 to 2.10) | 4.62 (4.58 to 4.64) | 4.26 (4.22 to 4.30) |
| Parser, with a result | 483 | 14.95 (14.66 to 15.42) | 6.89 (6.63 to 7.29) | 7.29 (7.07 to 7.74) | 4.36 (4.35 to 4.39) | 3.98 (3.96 to 4.00) |
| Sandbox, declined | 87 | 12.46 (10.99 to 13.52) | 8.78 (8.47 to 9.14) | 2.97 (1.51 to 4.00) | 4.50 (4.39 to 4.60) | 4.03 (3.94 to 4.09) |
| Sandbox, with a result | 54 | 80.29 (77.14 to 80.29) | 55.44 (55.27 to 58.61) | 9.80 (9.03 to 10.92) | 45.33 (44.57 to 46.08) | 43.10 (42.38 to 43.56) |
| Lookup | 1,809 | 7.42 (7.16 to 7.64) | 1.89 (1.88 to 1.90) | 5.30 (5.06 to 5.53) | none: in process | none |
| `lure_url_analyzer` | 15 | 26.36 (26.21 to 27.41) | 18.38 (17.67 to 18.39) | 8.60 (7.49 to 9.02) | 8.13 (8.11 to 8.29) | 7.85 (7.82 to 7.88) |
| Ended by the core | 138 | none | 2.07 (1.94 to 2.17) | | | |

The parser tasks with a result are mostly `email_address_fqdn_analyzer`, `url_extraction`, `parse_url`, `protected_url_analyzer` and `html_js_extraction`, several of them on observables that aren't files and have nothing to fetch. That is the likely reason their median `run_seconds` is lower than a declined task's; it wasn't checked task by task. Their slot time is higher because the core lands the result before it answers the end. The sandbox tasks with a result are `pdftotext`, `pdf_link_text`, `exif`, `pdf_analyzer`, `qrcode` and `archive`, whose tools take most of their time.

A lookup's 7.4 ms is mostly the end: 5.3 ms of landing its result. Its run in the pool is 0.44 ms with `analyze` 0.41, and its lease's decision 0.35 ms.

## `lure_url_analyzer`

15 tasks over the three runs, one for each email file. Medians and means, in milliseconds:

| Stage | Median | Mean |
|---|---:|---:|
| Core: the claim | 0.72 | 0.72 |
| **Core: the lease's decision** | **5.89** | **5.90** |
| of it, what the task reads: the root's tree and the results it reads | 3.43 | 3.45 |
| of it, the runs-last check | 1.24 | 1.24 |
| of it, the file's path, record and download URL | 1.04 | 1.03 |
| Core to pool: the answer (a 42 KB request at the median) | 0.52 | 0.56 |
| Pool: the input fetched | 1.03 | 1.37 |
| Pool: the tree's files fetched (`READS_TREE_FILES`: the email's body parts) | 1.02 | 1.06 |
| Process: fork, exec, loader, setup and containment, as for any parser | 3.46 | 3.55 |
| Process: the request parsed (42 KB) and `init` (one pattern compiled) | 0.50 | 0.52 |
| **Process: the module run** | **3.60** | **3.12** |
| of it, `analyze` | 3.53 | 3.03 |
| Process: exit to reap | 0.49 | 0.53 |
| **Core: the end handled** (the result landed) | **8.60** | **8.08** |
| From the claim to the slot given back | 26.36 | 26.31 |
| `run_seconds` | 18.38 | 18.14 |

So for the issue's question, whether it is the tree read or the lease wait: in the time charged to the module, it is the tree read and the runs-last check at the lease (4.7 ms together) and fetching the email's parts (1 ms). Its `analyze` is real work now, 3 ms on an email. The time a run-last task spends held back while the rest of the root finishes isn't charged to any run. After `run_seconds` ends, landing the result takes 8.1 ms.

## What the end costs in the core

The core's end handling is the largest single stage for every task that stores a result, and the second largest for a declined parser task. One more run of the same samples, on the first instrumented build of 2026-12-01 (the same code without the slot stamp), was made with `pg_stat_statements`: `tools/lease/measure --statements --jobs 1 --runs 1` with the eight samples as `--only`. It shows where Postgres spends its time, from one run on an earlier instrumented build, so #22 records its own before-and-after `pg_stat_statements` pair on one stack rather than comparing against this table. The figures are calls, mean milliseconds and the total:

| Statement | Calls | Mean | Total ms |
|---|---:|---:|---:|
| `SELECT analysis_mode, cancelled_at FROM analysis.roots ... FOR UPDATE` (the root's lock at a landing) | 841 | 0.84 | 710 |
| `SELECT pass FROM analysis.roots ... FOR UPDATE` (the root's lock at an end) | 1,353 | 0.52 | 704 |
| `hooks::load`'s tasks with no result, over the whole root (`hooks.rs`) | 800 | 0.81 | 647 |
| the claim | 1,628 | 0.13 | 212 |
| `hooks::load`'s results, over the whole root (62 rows a call) | 800 | 0.12 | 97 |

The two root locks are mostly waits, by their spread: each has a high standard deviation (1.9 and 1.4 ms), because the three pools end tasks of the same root at the same time even at one slot each. The other cost found is that `hooks::pre`, the observable modifier's `pre` rules, runs at every landing that adds or changes an observable. It loads the root's whole tree: its observables, paths, results and its done tasks with no result. That is 800 loads in a run of 1,136 tasks. Each load grows with the root, so a root's landings cost in total about the square of its size, up to the load's caps of `MAX_TREE_OBSERVABLES` and `MAX_TREE_RESULTS` (20,000 each, `ace_sdk::tree`), past which each load costs the same. These statements together are about 1 ms of Postgres time a landing on these small roots.

Over the three instrumented runs Postgres used 5.3 to 5.6 CPU-seconds a run, about 4.8 ms a task, more than any pool. The core used 2.9 s (2.6 ms a task). The parser pool's container used 2.4 to 2.5 s for its 396 tasks, about 6.2 ms a task, of which the task processes' own CPU is 4.0 to 4.3 ms and the supervisor about 2 ms.

## The loader, measured alone

The loader's 2.6 ms is mostly the dynamic linker relocating the binary. `ace-parsers` is a position-independent executable of 111 MB with 187,000 dynamic relocations (`.rela.dyn` 4.5 MB), which write into 4.4 MB of `.data.rel.ro` and copy every page they touch. `tools/task-cost/loader` builds the same `ace-parsers` linked as a non-PIE executable (`-C link-arg=-no-pie`, in a target directory of its own, removed after). Then, in a container from the pool's own image (`ace-rs-parsers:latest`, built from HEAD), it starts each binary 3 series of 300 times with an argument the task mode refuses, so the process ends once `main` has dispatched. Each binary runs from the container's filesystem as the image's root and as `ace-rs-task`. Medians of each series, and the first series' range:

```sh
tools/task-cost/loader
```

| Binary | User | Wall, ms | CPU, ms | Minor faults |
|---|---|---|---|---:|
| PIE, as built today | root | 2.84, 2.76, 2.47 (2.18 to 7.19) | 2.77, 2.73, 2.43 | 1,551 |
| PIE | ace-rs-task | 2.76, 2.67, 2.49 (2.07 to 4.15) | 2.67, 2.57, 2.47 | 1,551 |
| non-PIE | root | 1.42, 1.24, 1.30 (1.19 to 2.78) | 1.37, 1.20, 1.27 | 539 |
| non-PIE | ace-rs-task | 1.34, 1.19, 1.42 (1.09 to 5.24) | 1.30, 1.17, 1.37 | 539 |
| `/bin/true`, the shell's fork and exec alone | either | 0.28 to 0.31 | 0.20 to 0.23 | 114 |

Linking without PIE saves 1.2 to 1.5 ms of wall time and about the same CPU on each start. That is about 11 to 14% of a declined task's slot time and 30% of its process's CPU. The user makes no difference. Neither does a 1 GB memory limit on the container, like the pool's own (two more series: 2.76 and 2.61 ms with PIE).

**The gap to the in-stack stage, not explained.** Alone, a whole start, from the shell's fork through exec, the loader, `ace::app()` and exit, takes about 2.5 to 2.8 ms (the PIE series as root). In the stack, the same parts take 3.94 ms: fork and exec 0.65, loader to `main` 2.60, setup 0.19, exit to reap 0.50. So a start in the stack takes about 1.1 to 1.5 ms longer than the same start alone. The likely contributors weren't measured apart:
- fork from the supervisor, a multithreaded tokio process, rather than from bash;
- the other pools and the core running at the same moment;
- the supervisor's runtime noticing the exit.

The loader script is the experiment that showed non-PIE was worth measuring in the stack. **#21's acceptance was the in-stack stage:** "process: loader to main" and "from the claim to the slot given back" in `tools/task-cost/measure`, against the figures above. The next section measures it, and records that #21 was declined.

## Non-PIE or packed relocations, in the stack (#21)

**Decided 2026-12-02: PIE kept, #21 closed as measured and declined.** ASLR on the image of the process that parses hostile files is worth more than what non-PIE saves: about 1.3 ms of loader time, which shortened a declined parser task's slot time by 1.1 ms (about 10%), and 1.4 ms of CPU a task process. Packed relocations, the only option measured that keeps ASLR, are slower. #24 (pre-spawned processes) was to take the loader out of the slot time instead; it was measured and dropped too, so the loader stays in each task's slot time, PIE is kept for ASLR, and the 1.4 ms of process CPU (about 35%, 4.09 to 2.66 ms) that non-PIE would save stays spent. PLAN.md decision 78 records this.

Packed relative relocations keep ASLR but make the loader slower, not faster. Non-PIE halves the loader. Linked without PIE, a declined parser task's "loader to main" falls from 2.49 to 1.18 ms (median), its process CPU from 4.09 to 2.66 ms, and its slot time from 10.6 to 9.5 ms. With `-z pack-relative-relocs` the relocation table shrinks from 4.5 MB to 105 KB, yet the loader takes 2.86 ms, 0.37 ms more than PIE, with the same page faults.

Measured on 2026-12-02, on the machine and setup of the baseline above. ace-rs at `a27b23de`, with `instrumentation.patch` applied for every build. Each variant changed only `ace-parsers`, through a temporary `crates/ace/build.rs` that gives the link one more argument for that binary alone, so `make prebuilt` built it with the same features as the other binaries:

```rust
fn main() {
    // B: "-Wl,-z,pack-relative-relocs"   C: "-no-pie"
    println!("cargo:rustc-link-arg-bin=ace-parsers=-no-pie");
}
```

```sh
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
git apply tools/task-cost/instrumentation.patch
make prebuilt
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep        # a new stack
tools/task-cost/measure --label v21-pie --runs 3 --build                # A
# write crates/ace/build.rs with B's argument
make prebuilt && tools/task-cost/measure --label v21-relr --runs 3 --build
# C's argument
make prebuilt && tools/task-cost/measure --label v21-nopie --runs 3 --build
rm crates/ace/build.rs
make prebuilt && tools/task-cost/measure --label v21-pie-2 --runs 3 --build   # A again
git apply -R tools/task-cost/instrumentation.patch
```

All four ran on one stack, in that order, each with its warm-up and three kept runs (1,136 tasks a run, 690 declined parser tasks over the three). A ran first and last to show drift: its two sets agree within 0.04 ms on the loader stage. `make prebuilt` relinked the `ace` crate's binaries for each variant, and `readelf` showed `ace-sandbox` unchanged (PIE, 4.5 MB of `.rela.dyn`) each time. The sandbox pool's declined tasks are therefore a control: their loader stage was 2.60, 2.64, 2.90 and 2.57 ms over the four sets. During B the control moved by 0.04 ms, so B's slowdown is the parser binary's own, which the binaries measured alone below confirm. During C the control was 2.87 to 2.91 ms in each of the three runs, about 0.3 ms over the A sets. That shift is not explained. It is consistent in all three runs, so it isn't noise between runs; it may be an interaction with the faster parser pool, which wasn't checked.

**A declined parser task**, in milliseconds. The median is over the 690 tasks of a set, with the range of its three runs' medians:

| Variant | Loader to main | Mean | Exit to reap | Spawn to reap | `cpu_seconds` | Claim to slot given back | Mean |
|---|---|---:|---:|---:|---:|---|---:|
| A. PIE (HEAD) | 2.51 (2.47 to 2.61) | 2.52 | 0.45 | 4.47 | 4.12 (4.02 to 4.41) | 10.69 (10.25 to 11.62) | 10.93 |
| A, again | 2.48 (2.41 to 2.51) | 2.48 | 0.44 | 4.41 | 4.06 (3.96 to 4.15) | 10.50 (9.59 to 11.28) | 10.69 |
| B. PIE, packed relative relocations | 2.86 (2.81 to 2.94) | 2.87 | 0.42 | 4.75 | 4.42 (4.30 to 4.61) | 11.02 (10.57 to 11.67) | 11.23 |
| C. Non-PIE | 1.18 (1.16 to 1.19) | 1.18 | 0.33 | 2.97 | 2.66 (2.60 to 2.74) | 9.52 (9.13 to 9.97) | 10.17 |

Parser tasks with a result moved the same way: the loader stage was 2.55 and 2.51 ms with PIE, 2.92 packed and 1.20 non-PIE.

The slot time is noisier than the loader stage, because it includes the core's end, and C's range overlaps the second A's. The process's own stages don't overlap: spawn to reap falls by 1.4 to 1.5 ms, about 1.3 ms of it the loader and 0.1 ms the exit, which has fewer copied pages to free.

**Each binary alone**, for page faults, which the stack doesn't record. This is the loop from `tools/task-cost/loader`, run on each variant's binary copied into a container from the e2e stack's parser image, 300 starts a series as `ace-rs-task`. The series are uneven: PIE in 9 series over three sittings, packed relocations in 6 over two and non-PIE in 3 in one, all in one session, so PIE's range covers more of the session's drift than the others'. They ran through a script that called the loader's own series function on each binary. `--binary` now does the same:

```sh
tools/task-cost/loader --user ace-rs-task --series 3 --runs 300 \
  --binary target/task-cost/variants/ace-parsers-pie \
  --binary target/task-cost/variants/ace-parsers-relr \
  --binary target/task-cost/variants/ace-parsers-nopie
```

It also times the image's own binary and `/bin/true`. Each variant's binary was copied out of `target/prebuilt` after its `make prebuilt`. The table gives the range of the series' median wall times, then the CPU and minor faults a start:

| Variant | Wall, ms (series medians) | CPU, ms | Minor faults | Size, bytes | `.rela.dyn` + `.relr.dyn` | ASLR of the binary's image |
|---|---|---|---:|---:|---|---|
| A. PIE | 2.03 to 2.40 (9 series) | 1.97 to 2.33 | 1,461 | 111,188,584 | 4,497,048 | kept |
| B. Packed | 2.57 to 2.86 (6 series) | 2.57 to 2.80 | 1,463 | 106,797,016 | 45,072 + 60,864 | kept |
| C. Non-PIE | 1.26 to 1.31 (3 series) | 1.20 to 1.23 | 546 | 106,734,704 | 45,048 | lost: loaded at a fixed address |

**Why packed relocations don't help.** The faults show where the time goes. A PIE start writes its base address into 185,499 `R_AARCH64_RELATIVE` slots (of 187,377 relocations in `.rela.dyn`), which fill 4.4 MB of `.data.rel.ro`, and each of those pages is copied on its first write. That copy is about 900 of the 1,461 faults, and non-PIE removes it. Packing changes only how the slots are listed: the table shrinks by 4.4 MB, but every slot is still written and every page still copied, so the faults stay the same. Reading the 4.5 MB table was not the cost, since its pages come from the page cache. Why packed is 0.4 ms *slower* wasn't found. A packed relocation keeps its addend in the slot, so the loader reads each slot before it writes it, where RELA's loader only writes. If that read mapped each page before the write copied it, packed would take more faults, but it takes 1,463 against PIE's 1,461, so the faults don't support that explanation. glibc's `LD_DEBUG=statistics` gives no times on arm64.

**What else was looked at, and not measured:**
- *Lazy binding instead of `-z now`.* The binary already binds now (`FLAGS: BIND_NOW`, `FLAGS_1: NOW PIE`), and only 441 of its 187,818 dynamic relocations (187,377 in `.rela.dyn`, the 441 in `.rela.plt`) are `JUMP_SLOT`s that lazy binding would defer. Lazy binding would also leave the GOT writable. It isn't worth measuring.
- *Prelinking.* glibc dropped prelink support in 2.36 (the image has 2.41), and prelinking a PIE would fix its address, as non-PIE does.
- *Fewer relocations in the code.* `.data.rel.ro` is spread over the whole program: `nm` names only 1.1 of its 4.4 MB, mostly anonymous Rust constants (the largest 142 KB) and some C and C++ tables (OpenCV's, libxml2's). The other 3.3 MB has no symbol. No one table would remove a large share.
- *`-C relocation-model=static` for the whole build.* It would also skip the GOT indirections in the code, but Cargo applies it to every crate and every binary, not to one. The per-binary link argument already removes the relocations.

**Containment with a non-PIE binary.** Every declined and every result-storing parser task in C's runs went through the task process's containment, as its "contained:" stage shows, and finished done, and each sample's comparison report had as many differences from ace3's tree as in A's runs. `tests/e2e/run --only command` passed on a new stack with the non-PIE `ace-parsers` image (the GUI command runs contained on the parser pool, though as the `ace` binary). The ace-pool tests that run contained processes (`containment::`, `hung_tasks::`, `supervisor::`, 75 tests) passed with their own task binaries, `containment-test-task` and `test-pool`, linked without PIE the same way. `readelf` showed `EXEC`.

**The sandbox pool's binary has the same cost.** `ace-sandbox` links the same program with the same 4.5 MB of relocations, and its declined tasks' loader stage is 2.57 to 2.64 ms, like the parsers'. A non-PIE link would cut it the same way, with the same trade-off, since it is a contained parser of hostile files too, so the decision above keeps it PIE as well. `ace-lookups` and `ace-scanners` have the same relocations, but they don't start a process per task, so they pay the loader once.

**What these numbers include.** The instrumented build, which the baseline shows adds 0.15 to 0.2 ms of process CPU in every variant alike. One slot a pool. A site's dev stack was in a restart loop on the same VM, as for the baseline. Only arm64 was measured: x86-64's loader and relocation count differ.

## A narrower load for `hooks::pre` (#22)

At a landing, the observable modifier's `pre` rules read the root's whole tree (`hooks::load`) at HEAD. With #22 they read the part of the tree they can reach from what the landing touched (`hooks::slice`). That part is the touched observables, and around each one what the tree conditions of the rules that can match it read, scope by scope. The rules evaluate the part as they would the whole tree. Where the part can't answer, the whole tree is read, as before: when a rule reaches a `global` condition or the evaluation spends its budget (the part's evaluation is thrown away and made again), when the root may be past the 20,000-row caps, for a root made before migration 0097, whose counts are unknown, and when the part would hold more than a fifth of the root (*A part or the whole tree*, below). Each fallback is logged at DEBUG with a `reason` field. `crates/ace-core/src/hooks.rs`'s module docs say how it works. The test `eligibility::sliced::a_landings_pre_rules_read_the_same_rows_however_large_the_root` counts the rows a landing's `pre` rules read, from `pg_stat_xact_user_tables`. At HEAD the count was 12 rows on a small root and 5,012 on the same root with 1,000 more observables, results, additions and tasks elsewhere. With #22 the two counts are within 10 rows of each other.

The root's counts (`analysis.roots.observables_added` and `results_added`) are kept by the writers: a landing, a submission and the hooks add up what they inserted and update the root's row once a transaction (`tree::Added`). An earlier version counted with a trigger per inserted row, which made a landing that adds many observables quadratic: each update of the root's row walked the versions the transaction's earlier updates left. On the stack's Postgres, 16,000 inserts in one transaction took 4.8 to 6.4 s with the trigger against 0.57 to 0.82 s without it.

**What counting costs.** Measured on 2026-12-02 in the dev stack's Postgres 18, on a scratch database migrated to 0097: one transaction inserts n rows into `analysis.observables`, one statement each in a `DO` loop, then runs the one update of the root's counts a writer makes, and rolls back. Three runs of each, while the e2e test's stack ran beside it:

| n | the inserts, ms (three runs) | the counts' update, ms |
|---|---|---|
| 2,000 | 65.5, 71.7, 68.8 | 0.53, 0.55, 0.42 |
| 8,000 | 255.8, 280.4, 262.8 | 0.43, 0.47, 0.42 |
| 16,000 | 1,122.1, 663.9, 746.0 | 0.49, 0.43, 1.36 |

The update costs about half a millisecond whatever the number of rows. `eligibility::sliced::a_landing_counts_what_it_adds_in_one_update` checks that a landing updates the root's row as many times when it adds 200 observables as when it adds one.

**A part or the whole tree.** A part reads its observables by id, so a part that reaches most of a large root costs more than reading the root whole. Measured on 2026-12-02 on a scratch database of the dev stack's Postgres 18, with the scripts in `tools/task-cost/hooks-part/`: a root of 19,000 observables in a binary tree, each with one result and three done tasks, two of them with no result, so within both of the 20,000 caps `slice` reads a part to, among 37 roots of 11,111 observables (`populate.sql`). Each script runs twice in one `psql` session, as a pooled connection is warm, and the second run's statement times are summed (`\timing`). The timed statements are the ones the code runs, with their parameters bound (`\bind`), so the arrays are parameters, not text in the statement. `load.sql` is `load`'s head and six statements. `part.sql` is what `slice` reads for a `descendants` condition from one observable: the head, the touched observable with its files, the walk down, the results and additions of what it reached, those observables with their files, and their file_type results. The ids one statement passes the next are read again by an untimed query.

```sh
tools/task-cost/hooks-part/run setup     # the database hooks_part, migrated and populated
tools/task-cost/hooks-part/run 3         # three runs
tools/task-cost/hooks-part/run drop
```

Three runs, median and range in ms:

| What was read | Observables in the part | ms |
|---|---|---|
| `load`, the whole root | 19,000 | 37.2 (36.9 to 37.5) |
| a part | 10,808 | 90.3 (88.1 to 95.6) |
| a part | 8,191 | 68.5 (68.4 to 75.0) |
| a part | 6,712 | 63.6 (60.9 to 65.1) |
| a part | 4,095 | 38.2 (35.5 to 45.7) |
| a part | 2,047 | 21.1 (20.2 to 24.1) |
| a part | 1,023 | 11.2 (11.1 to 11.3) |
| a part | 255 | 4.4 (4.0 to 4.4) |
| a part | 127 | 3.1 (2.9 to 3.4) |

A part costs about 8 µs an observable plus about 2 ms, and the whole root about 2 µs an observable, so they cost the same at about 4,300 observables, between a fifth and a quarter of this root. Two earlier sets of three runs the same day, on a root of two results an observable (past the results cap, so `slice` would have refused it) and with the arrays as text in the statements, put it at about 3,600 and 4,400. `hooks::PART_SHARE` is 5: a part of more than a fifth of the root's counted observables is read whole instead, checked on what the landing touched, after the walk down and before the observables around are read. A part of up to `hooks::PART_ALWAYS` (100) observables is read as a part on any root; on a root too small for the share to choose it that costs about 3 ms at most, and keeps the tests' small roots on the part. `eligibility::sliced::a_part_holding_most_of_the_root_is_read_as_the_whole_tree` tests both bounds. The numbers are for this tree's shape: a root with more results or tasks per observable makes both reads dearer, and its break-even may move.

**A part given up.** When the walk down reaches past the share, `slice` gives the part up and `load` reads the whole tree, under the root's lock. The walk is bounded: it stops one row past the share (`LIMIT` on the recursive query, which Postgres stops early), so it can't walk the whole root first. `fallback.sql` times what `slice` reads before it gives up, from the root's file, whose walk reaches all 19,000 observables, in the same three runs:

| The walk down from the root's file | ms before `load` | with `load` |
|---|---|---|
| stopped at 3,801 rows, as `slice` stops it | 5.2 (5.1 to 5.3) | about 42.4 |
| unbounded, as before the bound | 30.6 (30.4 to 34.9) | about 67.8 |

So a part given up costs about 1.14 times `load` where it cost about 1.8 times. "With `load`" adds the medians; the two were not run together.

**The end handled, in milliseconds.** Measured on 2026-12-02 on the machine and setup of the baseline. ace-rs was at `53ed10df` with #22 uncommitted, and `instrumentation.patch` was applied for every build. All three sets ran on one stack made fresh for them, in this order, each with its warm-up and three kept runs: HEAD (A), #22 (B), then HEAD again (A again), to show drift. The median is over all the class's tasks, followed by the range of the three runs' medians:

| Class (tasks over three runs) | A. HEAD | B. #22 | A again |
|---|---|---|---|
| Lookup (1,809) | 4.88 (4.78 to 5.06) | 4.26 (4.13 to 4.38) | 5.74 (5.64 to 5.83) |
| Parser, with a result (483) | 7.03 (6.72 to 7.42) | 6.26 (6.09 to 6.42) | 7.42 (7.33 to 7.43) |
| `lure_url_analyzer` (15) | 8.36 (8.25 to 8.69) | 6.31 (5.83 to 7.02) | 8.45 (8.19 to 9.77) |
| Parser, declined (690) | 1.76 (1.63 to 2.01) | 1.74 (1.63 to 1.84) | 2.02 (1.99 to 2.28) |
| Sandbox, with a result (54) | 8.35 (8.20 to 8.89) | 9.11 (7.86 to 9.41) | 10.08 (9.47 to 11.47) |
| Sandbox, declined (87) | 3.66 (3.23 to 4.10) | 2.52 (1.70 to 2.69) | 2.63 (1.55 to 4.30) |
| Lookup, from the claim to the slot given back | 6.94 (6.74 to 7.36) | 6.34 (6.14 to 6.40) | 7.97 (7.95 to 8.00) |
| Parser with a result, from the claim to the slot given back | 14.36 (13.36 to 14.88) | 13.36 (13.11 to 13.89) | 15.20 (14.89 to 15.41) |
| `ace compare`'s seconds, each run | 29.6, 30.4, 28.1 | 28.6, 27.8, 27.8 | 27.6, 28.9, 28.3 |

For the parser and lookup tasks that land a result, `lure_url_analyzer`'s included, the end handled falls by 0.6 to 2.1 ms. Both of HEAD's ranges lie above #22's for each of them. The declined tasks and the sandbox's tasks show no change beyond the spread between the sets. Every kept run had 1,136 tasks.

**On a larger root.** `ace-rs/pcap/many_hosts.pcap` is the sample with the most observables: 376 in ace3's tree, against about 60 for each of the eight samples. It makes 1,739 tasks a run. The harness takes it with `--sample`, new for this:

```sh
tools/task-cost/measure --label v22b-change-big --runs 3 --build --sample ace-rs/pcap/many_hosts.pcap
```

| Class (tasks over three runs) | A. HEAD | B. #22 | A again |
|---|---|---|---|
| Lookup (3,189) | 14.04 (13.25 to 15.14) | 4.93 (4.81 to 5.15) | 8.98 (8.09 to 9.26) |
| Parser, with a result (792) | 58.99 (58.28 to 59.11) | 7.12 (6.92 to 7.64) | 12.02 (9.87 to 12.84) |
| Parser, declined (774) | 39.21 (38.28 to 39.29) | 2.10 (1.81 to 2.44) | 4.90 (3.23 to 5.49) |
| Sandbox, declined (150) | 4.93 (4.34 to 5.39) | 3.61 (3.20 to 4.35) | 8.43 (6.54 to 9.90) |
| Sandbox, with a result (6) | 101.26 (100.61 to 114.93) | 116.23 (116.12 to 127.92) | 116.68 (115.27 to 129.10) |
| Lookup, from the claim to the slot given back | 15.99 (15.08 to 17.30) | 6.84 (6.67 to 7.02) | 10.82 (10.06 to 11.09) |
| `ace compare`'s seconds, each run | 50.4, 53.9, 53.9 | 11.4, 11.1, 11.6 | 15.1, 16.2, 16.1 |

On this root the end handled falls in every class but the sandbox's six tasks with a result: against HEAD's second set, to 55% of it for a lookup, 59% for a parser task with a result and 43% for a declined one. That includes the declined tasks, whose ends don't run the `pre` rules. Their end takes the root's lock. With #22 a sibling's landing holds that lock for less time, so less of a declined end is spent waiting for it. That explanation is inferred: the stamps can't tell a wait for the lock from work done under it. HEAD's two sets on this root differ from each other, by 1.6 to 8 times in the lookup and parser classes. The first ran on a stack made minutes before, and the guess is that its tables' statistics were not yet gathered, so `load`'s plans were worse; that wasn't checked. The previous measurement of #22, with the trigger, saw the same order between its two HEAD sets on another fresh stack. Both are above #22's in every class above but the six sandbox tasks.

**What Postgres spent on it.** `pg_stat_statements` was read on the same stack, after each build's stage runs, for #22's earlier build, which counted with a trigger: one run of `tools/lease/measure --statements --jobs 1 --runs 1`, over the eight samples (`--only` each) and over `many_hosts.pcap`. It was not read again for this build, whose `hooks::slice` reads each observable's files in a statement of their own and whose writers update the counts once a landing. Calls, the mean and total ms, and the rows returned:

| Statement | Eight samples, HEAD | Eight, #22 | `many_hosts.pcap`, HEAD | `many_hosts.pcap`, #22 |
|---|---|---|---|---|
| `hooks::load`'s tasks with no result | 794, 0.060, 48, 17,993 | not run | 1,174, 0.630, 740, 382,093 | not run |
| `hooks::load`'s results | 794, 0.109, 87, 51,471 | not run | 1,174, 0.197, 231, 688,696 | not run |
| `hooks::load`'s observables | 794, 0.027, 22, 20,368 | not run | 1,174, 0.181, 213, 340,699 | not run |
| `hooks::load`'s additions | 794, 0.016, 12, 23,822 | not run | 1,174, 0.085, 100, 412,076 | not run |
| `hooks::load`'s files | 794, 0.014, 11, 5,781 | not run | 1,174, 0.036, 42, 56,624 | not run |
| the root's head (with #22, and its counts) | 794, 0.009, 7, 794 | 781, 0.010, 7, 781 | 1,174, 0.009, 10, 1,174 | not among the 60 listed |
| `hooks::slice`'s touched observables, with their paths, matches and tasks with no result | | 781, 0.054, 42, 1,091 | | 1,172, 0.052, 61, 1,694 |
| `type_step::results_of`, `hooks::load`'s and other callers' | 1,789, 0.035, 63, 5,224 | 987, 0.014, 14, 458 | 2,600, 0.135, 350, 57,186 | 1,425, 0.012, 17, 511 |
| the root's lock at a landing | 830, 8.49, 7,043 | 830, 7.66, 6,357 | 1,223, 18.19, 22,251 | 1,223, 11.24, 13,741 |
| the root's lock at an end | 1,334, 2.82, 3,765 | 1,331, 2.54, 3,378 | 1,795, 4.68, 8,399 | 1,795, 2.87, 5,142 |

The hooks' own statements went from 187 to 49 ms of Postgres time over the eight samples' run, and from about 1,340 ms to about 70 ms over the larger root's. The rows they returned went from about 120,000 to about 1,900, and from 1.9 million to about 2,900, the head's rows included. `hooks::load`'s statements are not among the 60 listed for #22's runs, so if any landing read the whole tree, those loads cost less than the 60th statement. The two locks' waits fell too. The statement statistics ran with each pool's own number of slots, because `tools/lease/measure` doesn't set one slot. So the lock waits include contention between slots, which the stage tables, at one slot, don't.

**The e2e comparison.** `make e2e PREBUILT=1 ARGS="--only compare"` on this build of #22 compared all 474 samples with none failed and every difference explained: 8,298 differences, 0 unexplained. On #22's earlier build it was 8,289 and on HEAD's instrumented build 8,294. Those two reports differed in 22 samples, each an explained row about a file's `redirection` or a file's md5 and sha256 observables, going both ways. No hook writes redirections or hashes, so they are taken to be variation between runs. No difference between those reports touched an `observable_modifier` result, tag or directive. This build's report was not diffed against HEAD's.

**What these numbers include.** The instrumented build. One slot a pool for the stage tables, and the pools' own slots for the statements. The stack's database held each set's roots on top of the last. "A again" needed migration 0097 undone by hand on the stack's database (its two columns dropped and its row in `_sqlx_migrations` deleted), since HEAD's core refuses a migration it doesn't know. Not measured in the stack: a site's `pre` rules with tree conditions. The e2e overlay's two `pre` rules have none, so these runs exercised only the part that holds what a landing touched. The walks up and down are timed only on the scratch database above. The scaling test covers how many rows they read, and `eligibility::sliced::over_a_part_the_pre_rules_do_what_they_did_over_the_whole_tree` covers what they match.

## The slot given back before the end (#23, dropped)

Measured 2026-12-02 and dropped by the owner; #23 closed as not planned. The code was never committed: PLAN.md decision 22 stands as it was, and a pool still holds a task's slot until the core has answered its end.

**What was built and measured.** A task gave its slot back once it had run, a parser's once its process was reaped, and sent its end after, under the owner's bound: one end permit a slot, taken before the slot was given back, and no lease request while every permit was out, so a killed pool would strand at most twice its slots. A failed end was sent again up to 5 times, the lease was renewed until the end landed, and shutdown waited for ends in flight within its grace. Its tests passed and the e2e comparison matched (474 samples, none failed, 8,295 differences, 0 unexplained). Its code and tests are kept as `tools/task-cost/slot-before-end.patch`, to reproduce these runs, and its instrumentation as `tools/task-cost/slot-before-end-instrumentation.patch`, which applies on top of it in place of `instrumentation.patch`: its slot stamp is in the hand-back after the run, where `instrumentation.patch`'s is where the lease loop drops the slot.

All runs were on the machine and setup of the baseline, ace-rs at `84dfcad1`, on the instrumented builds, in the order HEAD (A), #23 (B), HEAD again (A again), each a warm-up and three kept runs. HEAD's two sets differ by up to 15% in a class's total, so each figure for #23 is read against both.

**At one slot** (one stack, 1,136 tasks a run, 1,092 counted). From the claim to the slot given back, mean; median (range of the three runs' medians), in milliseconds:

| Class (tasks over three runs) | A. HEAD | B. #23 | A again | Saved, mean (B against each A) | Estimated |
|---|---|---|---|---|---|
| Parser, declined (690) | 10.02; 9.66 (9.55 to 9.82) | 7.73; 7.96 (7.68 to 8.35) | 10.58; 10.47 (10.08 to 10.95) | 2.28 to 2.85 | 3.04 |
| Parser, with a result (483) | 13.68; 12.18 (12.07 to 12.27) | 7.29; 6.37 (6.32 to 6.71) | 15.15; 13.28 (12.92 to 13.74) | 6.39 to 7.86 | 9.08 |
| Lookup (1,809) | 5.64; 5.45 (5.36 to 5.52) | 1.84; 1.63 (1.60 to 1.67) | 6.47; 6.14 (6.02 to 6.41) | 3.80 to 4.64 | 5.89 |
| Sandbox, declined (87) | 11.31; 10.57 (10.26 to 11.08) | 8.92; 8.84 (8.41 to 9.08) | 12.50; 11.76 (10.61 to 12.72) | 2.40 to 3.59 | |
| Sandbox, with a result (54), medians only | 70.28 (69.63 to 75.03) | 49.99 (47.66 to 54.42) | 82.00 (73.34 to 83.93) | 20 to 32 | |
| `lure_url_analyzer` (15) | 23.15; 24.39 (23.88 to 25.09) | 17.65; 16.50 (15.90 to 18.21) | 24.86; 25.68 (25.38 to 25.78) | 5.50 to 7.21 | |

The slot came back sooner by about the end's hops and handling, less than estimated because this stack's ends were quicker than the baseline's. But under the bound a one-slot pool claims nothing while its one end is in flight, so the slot then sat idle for as long: the idle time until the next lease request went from 0.03 ms to 2.09 (declined), 6.15 (with a result) and 4.29 (lookup), medians. `ace compare` took 27.4 to 29.1 s at HEAD (both sets) and 27.8 to 29.1 s with #23.

**At the stack's own slots** (a second fresh stack), with `measure --slots 8`: 8 slots for the parser and sandbox pools, what `tests/e2e/run`'s `pool_slots()` gives on this machine's 10 CPUs, with its 8 GB memory limit each, and the harness's own counts for the others, 16 lookups and 4 scanners, which are compose.yaml's defaults (compose.yaml alone gives the parser and sandbox pools 4, which wasn't run). Three collections a build: the eight samples one at a time (`--jobs 1`, 1,115 tasks a run), all at once (`--jobs 8`, as the e2e comparison runs them; 1,103 to 1,132 tasks a run in every build, which wasn't looked into), and `many_hosts.pcap` (1,689 tasks).

| `ace compare`'s seconds: median (range) | A. HEAD | B. #23 | A again |
|---|---|---|---|
| Eight samples, one at a time | 26.8 (26.3 to 27.4) | 28.1 (27.1 to 28.4) | 27.3 (27.1 to 27.9) |
| Eight samples at once | 11.1 (10.9 to 11.9) | 11.9 (11.1 to 11.9) | 12.1 (11.4 to 12.1) |
| `many_hosts.pcap` | 8.1 (8.1 to 8.4) | 8.1 (7.6 to 9.1) | 7.9 (7.9 to 8.4) |

| CPU-seconds a run (range of three) | A. HEAD | B. #23 | A again |
|---|---|---|---|
| Eight one at a time: Postgres, core, parsers, sandbox | 3.5–4.1, 2.4–2.7, 2.6–2.7, 8.2 | 4.4–4.8, 2.5, 2.6–2.7, 8.2–8.3 | 4.5–4.9, 2.5–2.8, 2.6–2.7, 8.2–8.3 |
| Eight at once: Postgres, core, parsers, sandbox | 3.9–4.4, 2.3–2.5, 2.6–2.7, 8.4–8.5 | 4.3–4.5, 2.3–2.4, 2.6–2.7, 8.5–8.6 | 4.4–5.1, 2.4–2.8, 2.6–2.8, 8.5–8.7 |
| `many_hosts.pcap`: Postgres, core, parsers | 6.1–6.5, 2.9–3.0, 3.4–3.5 | 5.7–6.6, 2.9–3.4, 3.5–3.7 | 5.8–6.2, 2.9–3.1, 3.4–3.6 |

With the samples one at a time #23 was slightly slower: 27.1, 28.1 and 28.4 s against 26.3 to 27.9 s across HEAD's two sets. With them all at once and on `many_hosts.pcap` it was no different. No CPU figure moved beyond the spread between HEAD's two sets. What did move, medians in ms (HEAD's two sets, then #23):

| | From the claim to the slot given back | From the claim to the end answered |
|---|---|---|
| `many_hosts.pcap`, parser, with a result | 71.9, 74.1 → 50.0 | 71.8, 74.0 → 99.9 |
| `many_hosts.pcap`, parser, declined | 45.0, 44.3 → 31.6 | 44.9, 44.2 → 62.0 |
| `many_hosts.pcap`, lookup | 53.8, 54.7 → 36.9 | 53.8, 54.6 → 62.7 |
| Eight at once, parser, with a result | 44.2, 49.3 → 25.7 | 44.1, 49.2 → 52.5 |
| Eight at once, lookup | 36.9, 40.2 → 23.3 | 36.8, 40.1 → 42.1 |

**Why it was dropped.** At 8 slots the pools weren't short of slots. The direct evidence is how long a freed slot sat idle before its pool's next lease request, medians in ms:

| The slot idle until the next lease request | HEAD | HEAD again | #23 |
|---|---|---|---|
| `many_hosts.pcap`: parser declined, with a result, lookup | 2.8, 4.1, 16.8 | 2.6, 5.3, 16.6 | 22, 38, 38 |
| Eight at once: parser declined, with a result, lookup | 6.1, 4.8, 12.9 | 5.5, 5.1, 14.1 | 17, 17, 28 |

Even at HEAD a slot waited milliseconds for work, and with #23 it waited longer, either for work to come due or for an end permit, which wasn't told apart. What the runs wait on is the core. A declined parser task's end handling in the core rises from 1.5 ms at one slot to 7.8 ms with the eight samples at once and 23 ms on `many_hosts.pcap`, at HEAD. Freeing slots early let a pool put up to twice as many tasks into the core at once, and each end landed later by about what the slot saved: a slot was held 30 to 48% less, and a task's result landed 5 to 40% later, with the summed `run_seconds` on `many_hosts.pcap` rising from 75 to 83 s a run to 88 to 114 s. The two cancel in a run's wall time.

The likely cause in the core is the wait for a root's row lock, which every end and landing takes (*What the end costs in the core*). That is inferred, not measured at 8 slots: the stamps can't tell a wait for the lock from work done under it. #27 is that end handling. What would show it is `pg_locks` sampled during a run at 8 slots, or `tools/lease/measure --statements` at 8 slots, whose lock statements' means would grow with the slots. Whether a pool ever ran out of end permits in these runs wasn't checked either. The target this points to is the core's end handling (#27), not the pool's slot.

```sh
# HEAD is 84dfcad1. B is HEAD with tools/task-cost/slot-before-end.patch applied for its build.
build_a() {   # HEAD, with HEAD's instrumentation
  git apply tools/task-cost/instrumentation.patch && make prebuilt && git apply -R tools/task-cost/instrumentation.patch
}
build_b() {   # #23, with its own instrumentation on top
  git apply tools/task-cost/slot-before-end.patch && git apply tools/task-cost/slot-before-end-instrumentation.patch
  make prebuilt
  git apply -R tools/task-cost/slot-before-end-instrumentation.patch && git apply -R tools/task-cost/slot-before-end.patch
}

# one slot: a new stack, then A, B, A again
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
build_a && ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
tools/task-cost/measure --label t23-a --runs 3 --build --modules
build_b && tools/task-cost/measure --label t23-b --runs 3 --build --modules
build_a && tools/task-cost/measure --label t23-a2 --runs 3 --build --modules

# eight slots: a second new stack, then A, B, A again, three collections each (X is a, b, a2)
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
build_a && ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
# for each of build_a (X=a), build_b (X=b), build_a (X=a2):
tools/task-cost/measure --label m23-X-j1 --runs 3 --build --slots 8 --jobs 1
tools/task-cost/measure --label m23-X-j8 --runs 3 --slots 8 --jobs 8
tools/task-cost/measure --label m23-X-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap
```

**What these numbers include.** The instrumented builds. The stacks' databases held each set's roots on top of the last. Not measured: 4 slots, the row-lock waits at 8 slots (#27), and whether any pool ran out of end permits.

## Task processes started ahead of their tasks (#24, dropped)

Measured 2026-12-02 and dropped by the owner; #24 closed as not planned. The code was never committed: a parser pool still starts each task's process after the task is leased. Its code and tests are kept as `tools/task-cost/pre-spawn.patch`, to reproduce these runs, and its instrumentation as `tools/task-cost/pre-spawn-instrumentation.patch`, which applies on top of it in place of `instrumentation.patch`: its `handed` stamp is where the request was written to a process started before the task.

**What was built and measured.** A parser or sandbox pool's supervisor kept one started task process for each slot that had none. A slot had one task process at a time, its spare or its task's: `concurrency` permits, each held by a process from its start until its reap. A task took a spare once its request was built, and when the task's process was reaped the next spare started while the task's end was sent. So with every slot idle there were `concurrency` spares, and spares never outnumbered the free slots. A spare was exec'd as before, as the task's user with an empty environment, and did what a task process did before it read its request: the types, then logging. It then read its request, built its module and contained itself, as before, so the containment order was unchanged, and it read stdin to its end, so it ran one task. Its rlimits counted its whole life, its start included, as before, and the module's deadline started when the request was handed over. In a pool with tools every spare got the tool socket, and a task whose module ran no tools closed it before containment. A spare carried the supervisor's types generation from before it started, and one taken after the supervisor's types changed was retired. A spare that died while it waited was retired with a WARN and the next one taken. At shutdown the supervisor closed the spares' stdin, which a task process read as no task and exited 0, and killed any still there after 2 s. Its tests (one task a process, the spare that waited being the one used, a spare replaced after use, stale and dead spares retired, a start failure failing the task with its reason, shutdown ending the spares within its bound) and all of `ace-pool`'s passed. The stale and dead-spare tests failed with their check taken out. `make test` and the e2e comparison were not run on it.

**Found on the way, not changed.** A task process doesn't read the site's types file at all: the supervisor starts it with an empty environment but for `ACE_RS_LOG`, so `ACE_RS_OBSERVABLE_TYPES` isn't set in it and `types_file::start` reads nothing. PLAN.md decision 66 says a contained task process reads the file once, before its containment. This holds at HEAD, with or without #24, and is #26.

**How it was measured.** One stack, made fresh from HEAD's instrumented build, then HEAD (A), #24 (B) and HEAD again (A again), each with the four collections below, each a warm-up and three kept runs. A again ran on A's binaries, copied aside after A's `make prebuilt`. ace-rs at `a7eac344`. The machine and setup of the baseline, ace3's stack up and idle and a site's dev stack in a restart loop.

```sh
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
git apply tools/task-cost/instrumentation.patch && make prebuilt && git apply -R tools/task-cost/instrumentation.patch
cp -R target/prebuilt target/task-cost/prebuilt-a
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
collect() {   # X is p24-a, p24-b, p24-a2
  tools/task-cost/measure --label $1-s1 --runs 3 --build --modules
  tools/task-cost/measure --label $1-j1 --runs 3 --slots 8 --jobs 1
  tools/task-cost/measure --label $1-j8 --runs 3 --slots 8 --jobs 8
  tools/task-cost/measure --label $1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap
}
collect p24-a
git apply tools/task-cost/pre-spawn.patch tools/task-cost/pre-spawn-instrumentation.patch
make prebuilt
git apply -R tools/task-cost/pre-spawn-instrumentation.patch tools/task-cost/pre-spawn.patch
collect p24-b
rm -rf target/prebuilt && cp -R target/task-cost/prebuilt-a target/prebuilt
collect p24-a2
```

`measure` reads the instrumented #24 build's `handed` stamp, the request written to a spare, and needs it to analyse that build's kept runs (`target/task-cost/p24-b-*`); a build without the stamp is analysed as before. With it, a task's stages run from the request built to the spare taken and handed the request, then to the request read, and the spare's start (fork and exec, the loader, setup) is reported apart as "spare, before its task", outside the sum. Every kept run of every collection had every sample and every task done, with the same task counts in each build: 1,136 at one slot, 1,115 one at a time at 8 slots, 1,115 to 1,132 at once, 1,689 on `many_hosts.pcap`.

**`ace compare`'s seconds**, median (range of three runs):

| Collection | A. HEAD | B. #24 | A again |
|---|---|---|---|
| One slot, the eight samples | 28.1 (28.1 to 28.4) | 27.9 (27.6 to 28.1) | 28.6 (27.9 to 29.4) |
| 8 slots, the eight one at a time | 27.6 (26.8 to 27.9) | 27.4 (26.6 to 27.9) | 26.8 (26.6 to 28.1) |
| 8 slots, the eight at once | 11.1 (9.8 to 11.6) | 10.6 (10.4 to 11.9) | 11.6 (11.4 to 12.6) |
| 8 slots, `many_hosts.pcap` | 8.6 (8.4 to 9.4) | 7.9 (7.9 to 8.9) | 7.6 (7.6 to 7.9) |

No run was faster beyond the spread. B's ranges overlap one or both of HEAD's in all four, and on `many_hosts.pcap` HEAD's second set was quicker than B.

**From the claim to the end answered**, ms, median over the class's tasks (range of the three runs' medians). The slot given back follows the end by 0.1 to 0.2 ms in every set, so the slot time moved the same way:

| Collection, class | A. HEAD | B. #24 | A again |
|---|---|---|---|
| One slot, parser declined (690) | 9.95 (9.78 to 10.05) | 7.51 (7.02 to 8.25) | 10.02 (9.87 to 10.17) |
| One slot, parser with a result (483) | 12.22 (11.77 to 12.50) | 9.72 (9.28 to 10.12) | 13.59 (13.24 to 14.01) |
| One slot, sandbox declined (87) | 10.70 (10.19 to 11.39) | 9.41 (9.21 to 9.72) | 11.52 (11.08 to 13.61) |
| One slot, sandbox with a result (54) | 73.92 (72.34 to 74.94) | 75.04 (71.33 to 77.04) | 82.93 (81.18 to 82.93) |
| One slot, lookup (1,809) | 5.41 (5.15 to 5.68) | 6.43 (6.19 to 6.93) | 6.33 (6.25 to 6.40) |
| 8 slots one at a time, parser declined | 29.71 (28.70 to 31.13) | 26.04 (25.24 to 27.06) | 27.89 (27.73 to 28.11) |
| 8 slots one at a time, parser with a result | 45.76 (44.71 to 47.22) | 37.84 (36.27 to 38.51) | 49.19 (46.02 to 49.30) |
| 8 slots one at a time, lookup | 31.19 (28.43 to 33.15) | 38.99 (36.72 to 40.55) | 31.71 (29.17 to 33.13) |
| 8 slots at once, parser declined | 31.73 (29.56 to 36.16) | 26.68 (25.94 to 27.13) | 29.30 (27.51 to 30.77) |
| 8 slots at once, parser with a result | 47.28 (41.57 to 58.43) | 43.69 (41.93 to 44.41) | 49.14 (46.72 to 52.52) |
| 8 slots at once, lookup | 37.20 (33.77 to 45.31) | 38.28 (34.41 to 40.64) | 39.92 (38.42 to 40.44) |
| `many_hosts.pcap`, parser declined (774) | 47.14 (41.85 to 52.70) | 38.71 (35.32 to 44.58) | 40.55 (38.20 to 43.57) |
| `many_hosts.pcap`, parser with a result (792) | 81.82 (74.13 to 89.55) | 67.64 (65.11 to 72.34) | 71.07 (69.92 to 71.52) |
| `many_hosts.pcap`, lookup (3,189) | 60.57 (55.76 to 67.77) | 58.15 (54.66 to 62.23) | 53.65 (52.91 to 54.08) |

Reading the request took 0.08 ms with #24 against 0.01 at HEAD, since the process woke from a blocked read. A spare was ready before its task every time: at one slot it had started 5.9 ms before the task's claim and waited 4.8 ms after its setup, at the median, and at 8 slots a parser pool's spare had waited 42 to 135 ms.

**CPU-seconds a run**, median (range of three):

| Collection: Postgres, core, parsers, sandbox | A. HEAD | B. #24 | A again |
|---|---|---|---|
| One slot | 4.1 (3.9–4.3), 2.7, 2.5, 8.1 | 4.9 (4.7–5.4), 2.6, 2.5, 8.1 | 5.0 (4.8–5.0), 2.7, 2.4, 8.1 |
| 8 slots, one at a time | 4.4 (4.0–4.6), 2.6, 2.8, 8.1 | 4.5 (4.4–4.7), 2.5, 2.6, 8.3 | 4.6 (4.3–4.7), 2.5, 2.6, 8.2 |
| 8 slots, at once | 4.4 (4.2–5.2), 2.5, 2.7, 8.6 | 4.3 (4.3–4.6), 2.3, 2.6, 8.6 | 4.5 (4.4–4.6), 2.5, 2.6, 8.5 |
| `many_hosts.pcap` | 6.6 (6.4–7.4), 3.0, 3.6, 0.6 | 5.6 (5.6–6.5), 2.9, 3.4, 0.6 | 5.7 (5.7–6.2), 2.9, 3.4, 0.6 |

No CPU figure moved beyond the spread between HEAD's two sets. A task process's own CPU is the same, as expected: the spare does the same start, earlier.

**The slot idle until its pool's next lease request**, ms, median (parser declined, parser with a result, lookup):

| Collection | A. HEAD | B. #24 | A again |
|---|---|---|---|
| One slot | 0.03, 0.03, 0.02 | 0.03, 0.03, 0.02 | 0.03, 0.03, 0.02 |
| 8 slots, one at a time | 14.1, 7.6, 17.7 | 9.2, 10.0, 16.0 | 14.5, 6.9, 19.1 |
| 8 slots, at once | 7.0, 4.6, 13.3 | 7.9, 6.9, 12.9 | 5.6, 5.0, 14.0 |
| `many_hosts.pcap` | 3.3, 5.2, 18.0 | 6.1, 7.3, 15.6 | 2.4, 4.6, 15.8 |

At 8 slots a freed parser slot already waited milliseconds for its next task at HEAD, and with #24 it mostly waited longer.

**What the runs showed.**
- At one slot a parser task's time from the claim to its end answered fell by 2.4 to 3.9 ms, and the ranges of #24's runs don't overlap either of HEAD's. The process's start left the task: "fork and exec", "loader to main" (2.55 to 2.69 ms at HEAD) and the setup stages are gone from it, and taking a spare and handing it the request took under 0.02 ms.
- No run's wall time moved beyond the spread, at one slot (27.6 to 28.1 s against HEAD's 27.9 to 29.4) or in any of the three collections at 8 slots. No CPU figure did either.
- At 8 slots with the samples one at a time, a parser task's time from the claim to its end answered fell beyond HEAD's spread: declined 25.24 to 27.06 ms against 28.70 to 31.13 and 27.73 to 28.11, with a result 36.27 to 38.51 against 44.71 to 47.22 and 46.02 to 49.30 (the ranges of the runs' medians). The core's end handling was about the same in both builds there (declined 8.83 against 9.97 and 11.07, with a result 21.26 against 21.75 and 22.25), so the gain is the process's start leaving the task.
- With the samples at once and on `many_hosts.pcap` the parser tasks' times fell too, by 1.8 to 14 ms, but #24's range overlaps HEAD again's in both, and HEAD's two sets differ from each other by up to 11 ms, so those are within the drift.
- A lookup's time didn't fall at 8 slots, and with the samples one at a time it rose by 7 ms against both HEAD sets (38.99 against 31.19 and 31.71). Why wasn't looked into.
- At one slot the core's end handling of a declined parser task rose from 1.64 and 1.58 ms at HEAD to 2.86 ms with #24, which is why the task's time fell by less than the 3.4 ms estimated. It wasn't explained. One guess, not checked: with parser tasks shorter, more of their ends meet a sibling's landing on the root's lock.

**Why it was dropped.** The shown part: the gain is real for a parser task's latency, at one slot and at 8 slots with the samples one at a time, and it changed no run's wall time or CPU, at one slot or at 8, while the lookups were 7 ms slower with the samples one at a time. The inferred part: at 8 slots the parser pool wasn't short of started processes or of slots. Its spares had waited 42 to 135 ms after their setup when their task came, at the median, and a freed parser slot already waited milliseconds for its next task at HEAD. What the runs wait on there is likely the core's end handling, 6.5 to 42 ms a parser task at 8 slots against 1.6 at one, as #23 found too. That is inferred from these stages, which can't tell a wait for the root's lock from work done under it. The core's end handling at 8 slots is the target this points to: #27.

**What these numbers include.** The instrumented builds. One stack, whose database held each set's roots on top of the last. HEAD's two sets drifted by up to 11 ms on a class's median at 8 slots, so a difference smaller than that between B and either HEAD set isn't read as a change. Not measured: 4 slots, a spare's memory (an idle process that has run the loader and nothing else), and the pool's own log of spares retired or replaced during these runs.

## The core's end handling at 8 slots, and PostgreSQL 19 (#27)

Measured 2026-12-02, ace-rs at `af3227dc`, on the machine and setup of the baseline (ace3's stack up and idle, a site's dev stack in a restart loop). Nothing in the code changed. #23 and #24 found that at 8 slots a run waits on the core's handling of a task's end, and guessed that the wait was for the root's row lock. This splits that handling into the wait for the lock and the rest, and runs the same collections on PostgreSQL 19.

**The short answer.** At 8 slots the wait for the root's row lock is 21 to 48% of an end's handling in the core, by class and root. It is the largest single part for a lookup, and about half of all the time the core's connections spend in Postgres, or three quarters on `many_hosts.pcap`. While another end waits behind the lock, its holder is waiting for the core's next statement about half the time or more (46 to 66% of the samples of that contended hold, give or take 2 to 4 points). Executing statements is 28 to 52% of it, the commit's WAL flush 2 to 7%, and `NOTIFY`'s commit lock under 1%. Outside the lock, getting a connection and sending `BEGIN`, and for a parser task the two scan statements after the commit, take as long as the lock wait or longer for a declined task. Postgres itself spends about 0.01 ms on them, so that time is in the core, and it isn't explained yet. PostgreSQL 19 changed nothing beyond the spread: not a run's wall time, not the end's handling or any part of it, not the lock-wait share, and not Postgres's or the core's CPU.

**What was added for this.** `instrumentation.patch` now also stamps, in the core, each transaction's start (`begin`, before the pool hands out a connection), `begun` (after `BEGIN`), each root-lock statement (`lock`, `locked`: `queue::lock_root_in_pass` and `orchestrator::lock_root`), and the commit (`commit`, `committed`). The stamps go in a task-local list that the end handler logs as `marks` on its `taskcost end` event. `measure` splits "core: the end handled" at these stamps into its `end: ...` lines. Those lines aren't in the stages' sum. Three options are new:

- `--statements` loads `pg_stat_statements` (Postgres restarts once), resets it before each run and keeps the run's statements, with `pg_stat_lock` on 19.
- `--locks` runs two `psql` samplers in the postgres container during each run. One reads `pg_stat_activity` every 5 ms: each backend that isn't idle, its state, its wait event, how long its statement has run and the statement. The other reads the locks not granted from `pg_locks` every 50 ms, each with its type, mode, the waiting statement and what the blocking backends are doing (`pg_blocking_pids`). `pg_locks` takes every lock partition, which is why it runs ten times less often.
- `--pg-set NAME=VALUE` sets a server variable for the collection (`ALTER SYSTEM`, then a reload) and resets it when the collection ends, failed or not. Each run's `run.json` records the settings `ALTER SYSTEM` had made (`server_settings`) and whether it was sampled, and a collection warns when it starts on settings an earlier one left.

A sampler's errors go to `activity.err` and `locks.err` beside its rows, and a collection stops when a sampler reports an error other than its own ending, or kept no rows. `measure --analyze` prints every table below from a collection's kept runs: the `end: ...` lines, the statements, the core's connections by what they did, the lock waits seen, the locks not granted, the holder at each wait at the head of the queue, and the per-run means of `pending_above` and `hooks::load`'s tasks with no result. The first collections here were taken before the sampler checks and the reset were added; their `.err` files don't exist, and their samplers' rows were checked by hand (every run has rows at a 5.00 ms interval).

`tools/task-cost/pg19/` held the PostgreSQL 19 image (`docker/postgres/Dockerfile` on `postgres:19.0-alpine3.24` with the same pgvector 0.8.7) and `compose`, which wrote `compose.pg19.yaml` at the checkout's root (git ignored it; Compose resolves its build contexts from that directory): compose.yaml with that image for the postgres service, for a fresh e2e stack through `ACE_RS_E2E_COMPOSE`, whose `up --build` builds the image. compose.yaml and the dev stacks were not touched. #28 moved the stack to 19 and removed `tools/task-cost/pg19/`. To measure 18 against 19 again, `git checkout 7489f81a -- tools/task-cost/pg19` brings the recipe back; with its Dockerfile's `FROM` set to `postgres:18.6-alpine3.24` and `compose`'s second `sed` expression turned round (the stack's `ace-rs-postgres:19.0-pgvector0.8.7` to an `18.6` tag), it makes a fresh e2e stack on 18 through `ACE_RS_E2E_COMPOSE`, and the commands below run with 18 and 19 the other way round. Git no longer ignores the `compose.pg19.yaml` it writes, so remove it after.

```sh
git apply tools/task-cost/instrumentation.patch && make prebuilt && git apply -R tools/task-cost/instrumentation.patch
collect() {   # $1 is the set: pg18a, pg19, pg18b
  tools/task-cost/measure --label $1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label $1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
  tools/task-cost/measure --label $1-j8-locks --runs 3 --slots 8 --jobs 8 --statements --locks
  tools/task-cost/measure --label $1-big-locks --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements --locks
}
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep && collect pg18a      # PostgreSQL 18.6
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
tools/task-cost/pg19/compose && export ACE_RS_E2E_COMPOSE=compose.pg19.yaml
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep && collect pg19       # PostgreSQL 19.0
tools/task-cost/measure --label pg19-j8-dt1ms --runs 3 --slots 8 --jobs 8 --statements \
  --pg-set "deadlock_timeout = '1ms'" --pg-set "log_lock_waits = off"                 # for pg_stat_lock
docker compose -p ace-rs-e2e -f compose.pg19.yaml --profile e2e down -v && unset ACE_RS_E2E_COMPOSE
ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep && collect pg18b      # PostgreSQL 18.6 again
```

Three fresh stacks, in the order 18, 19, 18, each made by `tests/e2e/run --only none --keep` from the same instrumented binaries. Each collection is a warm-up run and three kept runs, at `--slots 8` (8 parser and 8 sandbox slots, 16 lookups, 4 scanners). Every kept run had every sample and every task done: 1,104 to 1,132 tasks with the eight samples at once, 1,689 on `many_hosts.pcap`. The `-locks` collections are the same runs again with the samplers, which slow what they watch. Over the nine kept runs of each kind (three sets), ranges:

| | Without samplers | With samplers |
|---|---|---|
| Eight at once: `ace compare`'s seconds | 9.6 to 11.4 | 10.4 to 12.1 |
| Eight at once: Postgres CPU-seconds | 3.6 to 4.0 | 5.4 to 7.8 |
| `many_hosts.pcap`: `ace compare`'s seconds | 7.3 to 8.1 | 8.4 to 10.9 (9.4 to 10.4 on 19, whose runs all had `pending_above`'s good plan) |
| `many_hosts.pcap`: Postgres CPU-seconds | 5.5 to 6.2 | 7.8 to 10.2 |

With the eight samples a sampled run was up to 0.7 s slower and Postgres used 1.4 to 4 CPU-seconds more. On `many_hosts.pcap`, where a run is shorter and its roots' lock queues longer, the samplers made a run 20 to 30% slower and cost Postgres 2 to 4 CPU-seconds. So the `-locks` collections are used only for where the time goes, and the collections without samplers for the stages and for 18 against 19. The `many_hosts.pcap` shares below come from runs the samplers slowed by 20 to 30%: they show where the time went in those runs, and with less load on Postgres the lock's queues, and the wait's share, may be shorter. `ace compare`'s seconds move in steps of about 0.25 s (it polls), so a difference under about 0.5 s between two runs isn't resolved.

**An end's handling, split.** Means in ms, which add up to the end handled, with the end's median (range of the three runs' medians). The three figures in a cell are the sets 18, 19 and 18 again:

| Eight samples at once | Parser, declined (690 a set) | Parser, with a result (483) | Lookup (1,809) |
|---|---|---|---|
| **The end handled, median** | 6.37 (6.23–6.54); 5.95 (4.75–6.61); 5.68 (4.53–6.87) | 16.87 (15.97–17.68); 15.60 (14.94–16.27); 16.45 (14.16–18.51) | 12.11 (11.56–13.32); 12.25 (12.09–12.61); 12.31 (12.09–12.60) |
| The end handled, mean | 8.93; 9.54; 9.55 | 19.86; 20.49; 21.39 | 13.34; 13.84; 13.70 |
| Before the transaction (the lease checked; for a result, its schema, its relationships, its uploads read) | 0.03; 0.04; 0.04 | 2.90; 3.19; 3.40 | 1.67; 1.82; 1.78 |
| A connection taken from the pool and `BEGIN` | 2.48; 2.29; 2.32 | 2.56; 2.63; 2.82 | 2.72; 2.79; 2.79 |
| In the transaction, before the lock | 0.10; 0.10; 0.10 | 0.18; 0.20; 0.19 | 0.02; 0.02; 0.02 |
| **The root's lock statement (its wait)** | **2.61; 2.95; 2.94** | **4.62; 4.26; 4.50** | **5.63; 5.83; 5.63** |
| Under the lock, to `COMMIT` | 0.94; 0.95; 1.01 | 5.46; 5.59; 5.88 | 2.90; 3.00; 3.08 |
| `COMMIT` | 0.34; 0.34; 0.35 | 0.43; 0.39; 0.41 | 0.40; 0.36; 0.40 |
| After the commit (a parser task's scans cancelled, `scans::cancel_for_task`) | 2.42; 2.87; 2.80 | 3.71; 4.23; 4.20 | 0.01; 0.01; 0.01 |

| `many_hosts.pcap` | Parser, declined (774) | Parser, with a result (792) | Lookup (3,189) |
|---|---|---|---|
| **The end handled, median** | 21.62 (20.28–24.28); 21.10 (19.80–21.85); 20.92 (20.25–22.06) | 35.18 (33.04–38.48); 36.41 (35.78–38.72); 37.28 (37.00–37.72) | 18.91 (17.25–19.95); 19.39 (19.02–19.77); 19.35 (18.80–20.05) |
| The end handled, mean | 20.65; 20.02; 20.46 | 47.38; 48.59; 48.28 | 21.91; 23.01; 22.57 |
| Before the transaction | 0.02; 0.03; 0.03 | 10.66; 11.63; 10.38 | 3.18; 3.61; 3.49 |
| A connection taken and `BEGIN` | 5.22; 5.23; 5.26 | 6.82; 7.21; 6.85 | 5.25; 5.49; 5.22 |
| In the transaction, before the lock | 0.08; 0.08; 0.08 | 0.00; 0.00; 0.00 | 0.02; 0.02; 0.02 |
| **The root's lock statement (its wait)** | **7.11; 7.25; 7.47** | **13.38; 13.95; 14.06** | **10.42; 10.79; 10.72** |
| Under the lock, to `COMMIT` | 0.94; 0.98; 1.00 | 5.54; 5.82; 5.82 | 2.73; 2.82; 2.78 |
| `COMMIT` | 0.24; 0.25; 0.25 | 0.33; 0.33; 0.37 | 0.29; 0.28; 0.32 |
| After the commit | 7.04; 6.19; 6.37 | 10.65; 9.64; 10.81 | 0.01; 0.01; 0.01 |

So the lock statement is 29 to 31% of a declined parser task's end with the samples at once and 34 to 37% on `many_hosts.pcap`, 21 to 29% of a parser task's with a result, and 41 to 48% of a lookup's. Its median is lower than its mean (a declined parser end: 0.66 ms median against 2.61 mean with the samples at once), because many ends find the lock free and some wait behind a queue. A landing takes the root's lock twice, once in `land_ending` and again in `finish_in`, and the second is always free. The lock statement's time also holds a round trip to Postgres, about 0.1 ms, which is what it takes when the lock is free (a sandbox task with a result: 0.10 ms).

**Getting a connection, and the scans after the commit.** These two outside the lock are as large as the lock wait for a declined parser task: 4.9 to 5.2 ms of its 8.9 to 9.6 ms mean with the samples at once (55%), and 11.4 to 12.3 of 20.0 to 20.7 on `many_hosts.pcap` (57 to 59%). A sandbox task's declined end on `many_hosts.pcap` spent 10.2 to 11.4 ms (median) getting a connection and sending `BEGIN`. Postgres spends 0.003 ms a `BEGIN` and 0.007 ms on each of the two scan updates (`pg_stat_statements`). `scans::cancel_for_task` runs on the end of every task of a worker with a module that has scanners, here every parser task, whether or not the task had a scan, and each of its two statements takes a connection from the pool. So the time is in the core, before a statement reaches Postgres. What it is wasn't found. The core has one pool of 10 connections (`DbConfig`'s default) for its ends, leases and loops. The 5 ms samples never saw more than 6 of the core's connections busy at once, which argues against an empty pool but can't see a connection held by the core outside a transaction. The other candidates are the pool's own handing-over and the core's runtime. Stamping the pool's acquire apart from `BEGIN`, with the pool's size and idle count, would tell them apart.

**Where the core's database time went**, from the 5 ms samples of the core's connections, as backend-milliseconds a run (median, range of three runs):

| | Eight at once, 18 / 19 / 18 again | `many_hosts.pcap`, 18 / 19 / 18 again |
|---|---|---|
| Every busy sample | 12,775 / 13,005 / 12,515 | 35,495 / 34,545 / 39,215 |
| **Waiting for the root's lock** | **6,730 (6,165–6,795) 53% / 6,545 (5,940–8,185) 50% / 6,360 (6,055–6,470) 51%** | **26,240 (26,030–26,440) 74% / 25,195 (25,130–26,335) 73% / 29,215 (22,080–30,250) 75%** |
| Executing a statement | 22% / 20% / 23% | 15% / 15% / 15% |
| Idle in a transaction, waiting for the core | 18% / 20% / 21% | 8% / 8% / 7% |
| Reading a statement's parameters from the core (`ClientRead` while active) | 4% / 5% / 4% | 2% / 2% / 2% |
| Flushing WAL at `COMMIT` (`WalSync`) | 4% / 4% / 4% | 1% / 2% / 1% |
| Any other lock | 0.2–0.3% | 0.0–0.1% |

`pg_stat_statements` agrees: in every run of the three sets the two root-lock statements took 81 to 83% of all the statements' time in Postgres with the eight samples (5.1 to 5.7 of 6.2 to 7.0 s), and 88 to 89% on `many_hosts.pcap` (16.9 to 19.3 of 19.2 to 21.8 s).

The waits are on the root's row (`analysis.roots`, the `FOR UPDATE` row lock): a waiter at the head of the queue waits on the holder's transaction (`transactionid`, `ShareLock`), and those behind it wait on the tuple (`tuple`, `AccessExclusiveLock`). No other lock type showed in more than a few samples. On PostgreSQL 19 with `deadlock_timeout` lowered to 1 ms for one collection (`pg19-j8-dt1ms`; `pg_stat_lock` counts only waits past it), each run counted 972 to 1,020 tuple waits (3.8 to 3.9 s of waiting) and 612 to 635 transaction waits (2.65 to 2.78 s). The 5 ms samples saw lock waits of up to 34 ms with the samples at once (median 4 to 7 ms a wait seen), and up to 1.4 s on `many_hosts.pcap`.

**What the holder was doing.** For each wait at the head of the queue in the 50 ms `pg_locks` samples, the holder's state (156 to 167 samples a set with the eight at once, 407 to 440 on `many_hosts.pcap`). These are shares of the *contended* hold, the time someone waits behind the lock, not of every hold. With 156 to 167 samples a share is good to about ±4 points (one standard error at 50%), and with 407 to 440 to about ±2. A sample whose holder had gone by the time `pg_blocking_pids` read it names no holder and was dropped: 4 to 9% of a set's samples. A holder is likelier to be gone when its last step is short, its `COMMIT` above all, so the `COMMIT` share leans low.

| The lock's holder was | Eight at once, 18 / 19 / 18 again | `many_hosts.pcap`, 18 / 19 / 18 again |
|---|---|---|
| idle in the transaction, waiting for the core's next statement | 40% / 50% / 47% | 28% / 35% / 32% |
| reading the core's statement (`ClientRead`) | 16% / 16% / 17% | 18% / 18% / 15% |
| executing a statement | 38% / 30% / 28% | 52% / 44% / 51% |
| flushing WAL at `COMMIT` | 4% / 4% / 7% | 2% / 3% / 1% |
| waiting for `NOTIFY`'s lock at `COMMIT` | 1% / 0% / 1% | 0% / 0% / 0% |

No one statement dominates the execution share with the eight samples: the largest are the landing's reads of what became eligible (`SELECT o.id, o.depth FROM analysis.observables ...`, 4 to 7% of the samples), the additions and their results, the queued tasks' insert and the results' insert, each 2 to 5%. On `many_hosts.pcap` one statement stood out in two of the three sets: `tree::pending_above`, which `Orchestrator::take_kept_types` calls under the lock for each file whose path it would settle, 51 times a run. The holder was running it in 16% of the samples on the first 18 stack and 11% on the second, the collections where its plan was bad (below). On 19 it was 1.5%.

**`pending_above`'s plan flips.** On a root still being analyzed, the planner estimates one task row for the root, from statistics gathered before the root existed, and can choose a nested loop whose inner side scans every observable of the root for each running task. `auto_explain` caught it on the first 18 stack: 898 running tasks × 218 observables, 162,000 buffer hits and 23 to 29 ms a call. With the other plan the same call takes 0.6 ms. Its 51 calls a run took 0.6 to 0.8 ms in all six of 18's runs without samplers (`pg18a-big`, `pg18b-big`), 22.6 to 24.0 ms in all three of `pg18a-big-locks`, 0.7 ms then 23.8 and 23.9 ms in `pg18b-big-locks`'s three, and 0.55 to 2.9 ms in 19's six. So on 18 the bad plan was in 5 of 12 runs, and in 5 of the 6 sampled runs against none of the 6 unsampled ones. That points at the samplers, or at what they change (a slower run, more time for autovacuum to analyze the tables mid-run), but the cause is open: one guess is the statistics autovacuum gathers while a root is being analyzed, and it wasn't checked. A bad plan costs about 1.2 s a run under the root's lock. One more statement showed on `many_hosts.pcap`: `hooks::load`'s tasks with no result (`t.state = 'done' ... NOT EXISTS ...`), 4 calls a run, 71 to 82 ms a call on 18 in 11 of its 12 runs (0.56 ms in the twelfth) and 27 to 34 ms on 19 in all six, about 300 ms a run under the lock on 18 and 110 ms on 19. Its plan wasn't looked at. The `auto_explain` capture was one more collection, the last on the first 18 stack, after `pg18a-big-locks`; it isn't among the collections above, and the stack was taken down after it, so no other collection ran with its settings (`measure` now resets what `--pg-set` set when a collection ends):

```sh
tools/task-cost/measure --label pg18a-big-explain --runs 1 --slots 8 --sample ace-rs/pcap/many_hosts.pcap \
  --pg-set "session_preload_libraries = 'auto_explain'" --pg-set "auto_explain.log_min_duration = '15ms'" \
  --pg-set "auto_explain.log_analyze = on" --pg-set "auto_explain.log_timing = off" --pg-set "auto_explain.log_buffers = on"
docker compose -p ace-rs-e2e -f compose.yaml --profile e2e logs postgres   # the plans
```

**`NOTIFY` at commit.** Postgres takes one database-wide lock to add to the notify queue at commit, so committers that notify go one at a time. A landing notifies: each result's insert does (`results_notify`, `ace_rs_results`), and so does each task queued (`tasks_notify`, `ace_rs_tasks`, one notification per module a transaction). A declined end mostly doesn't. Its task's update to `done` fires `tasks_notify`, whose function sends nothing for a task that is done. It notifies only when it wakes a held-back task, queues one through eligibility, or completes the pass (`root_completions_notify`). Waits on that lock (`object`) were 3 a run in the 5 ms samples, of 0.2 ms each, 0 to 1% of the holders, and on 19 with `deadlock_timeout` at 1 ms, 1 to 4 waits a run past 1 ms, 1 to 9 ms in all. So `NOTIFY` doesn't serialize the ends here.

**PostgreSQL 19 against 18.** Median (range) of three runs:

| | 18 | 19 | 18 again |
|---|---|---|---|
| Eight at once: `ace compare`'s seconds | 11.4 (10.6–11.4) | 11.4 (9.6–11.4) | 11.4 (9.6–11.4) |
| Eight at once: Postgres, core CPU-seconds | 3.6 (3.6–3.9), 2.4 (2.3–2.5) | 3.7 (3.6–3.9), 2.5 (2.4–2.6) | 3.7 (3.7–4.0), 2.4 (2.3–2.5) |
| `many_hosts.pcap`: `ace compare`'s seconds | 7.9 (7.3–8.1) | 7.9 (7.8–7.9) | 8.1 (7.9–8.1) |
| `many_hosts.pcap`: Postgres, core CPU-seconds | 5.8 (5.5–6.2), 2.8 (2.8–3.0) | 5.7 (5.7–5.7), 3.1 (3.1–3.1) | 6.0 (5.8–6.1), 3.0 (2.9–3.1) |
| Eight at once, parser declined: the end handled, median (range of runs' medians) | 6.37 (6.23–6.54) | 5.95 (4.75–6.61) | 5.68 (4.53–6.87) |
| `many_hosts.pcap`, lookup: the end handled | 18.91 (17.25–19.95) | 19.39 (19.02–19.77) | 19.35 (18.80–20.05) |
| The root's lock wait, share of the core's busy samples | 53%, 74% | 50%, 73% | 51%, 75% |

Every figure for 19 lies within or beside the range of the two 18 sets, in every class and stage of the tables above. The one statement that moved in every run is `hooks::load`'s (below). What 19 changes that could have mattered:

- *Foreign-key checks are faster.* An end's inserts check foreign keys (`queue.tasks` to `analysis.observables`, the results' and additions' to theirs). Their means didn't move: the results' insert 0.148, 0.141 and 0.160 ms with the eight samples, the tasks' 0.065, 0.064 and 0.069, the observables' 0.084, 0.080 and 0.090. The check is a small part of a 0.05 to 0.15 ms insert.
- *`NOTIFY` wakes only the backends listening on its channel.* `NOTIFY` wasn't a cost on 18 (above), so there was nothing for this to save.
- *`pg_stat_lock`* counts waits per lock type, but only those that outlast `deadlock_timeout` (1 s by default). At the default it counted no wait in any run. At 1 ms it gave the counts above, which agree with the samples. 19 also turns `log_lock_waits` on by default, which logs each wait past `deadlock_timeout`.
- *Autovacuum's new scoring and parallel workers.* Not measured directly. `pending_above`'s bad plan didn't appear in 19's six runs and did in five of 18's twelve, all of them sampled runs. That is one 19 stack, too few to credit 19 with it, and the plan's cause is open (above).
- *`hooks::load`'s tasks with no result* took 27 to 34 ms a call on 19 against 71 to 82 on 18, in every `many_hosts.pcap` run. Which change in 19 that is wasn't looked into. At 4 calls a run it is about 0.2 s of lock hold a run, which no run's wall time showed beyond the spread.

**The tests on 19.** `make test`'s database parts were run against a PostgreSQL 19.0 server from the same image (a throwaway container on the dev stack's network, its data on a tmpfs), through `ACE_RS_DATABASE_URL` in the dev container. `cargo nextest run --workspace --locked --no-fail-fast` passed: 3,020 tests run, 3,020 passed, 38 skipped, with `TestDb`'s template migrated on 19 (all 97 migrations). The doctests reported no failure. `tools/sqlx-check` applied every migration and then failed on one query's offline data: `ace_service::svs`'s runs with their tests' names (`LEFT JOIN svs.catalog_tests`, `.sqlx/query-e9c99bfe...json`). 19 describes the left-joined `t.name` as nullable, which is right, where 18 said it isn't. The query already marks the column `name?`, so the Rust type is `Option` either way and the code doesn't change. Only the checked-in data does, and it can match one server's answer at a time. The e2e stack on 19 started, migrated, and passed `--only none`. Its comparison wasn't run.

**What these numbers include.** The instrumented build, as for the other sections. The stamps are the core's realtime clock in one process. "A connection taken and `BEGIN`" includes the pool's handing-over, its check of the connection (sqlx pings a connection before handing it out), `BEGIN`'s round trip and any wait for the core's runtime to poll the task again. "The root's lock statement" includes one round trip. "Under the lock" includes every statement and the core's own work between them, and it ends when `COMMIT` is sent; `COMMIT` is its round trip, the WAL flush and `NOTIFY`'s lock. Samples are of `pg_stat_activity` in the postgres container, from connections named `ace`. `ace compare`'s own connections carry that name too, and its reads are in "executing" and "idle". A wait shorter than 5 ms is mostly missed by the samples and counted by the stamps. The stacks' databases held each collection's roots on top of the last, and each stack started empty. `pg_stat_statements` was loaded for every collection, so its own overhead is in every run alike. Not measured: 4 slots, the sandbox pool's tasks with a result (6 a run on `many_hosts.pcap`, 18 with the eight), the bad plan's cause beyond `auto_explain`'s one capture, and production-sized roots or rulesets.

### What upgrading to PostgreSQL 19 would take

It buys no speed in these runs. The owner decided to upgrade anyway, and #28 did, as this list says.

- **The image.** `docker/postgres/Dockerfile`'s `FROM postgres:19.0-alpine3.24` (`tools/task-cost/pg19/Dockerfile` was that change), and compose.yaml's two `ace-rs-postgres:18.6-pgvector0.8.7` tags and its comment about `/var/lib/postgresql/18/`. pgvector 0.8.7 builds and loads on 19 (migration 0061 creates the extension on a new database), and `pg_stat_statements` is in the image.
- **The dev stacks' data.** The volume is mounted at `/var/lib/postgresql`, and 19's image keeps its data in `/var/lib/postgresql/19/docker`, beside 18's. A 19 container on an existing volume doesn't start: its entrypoint refuses while another version's cluster is at `/var/lib/postgresql/*/docker` (found in #28; the measurement's stacks were fresh, so it didn't show here), so 18's directory is moved aside first. Moving the data is either a dump and restore (`pg_dumpall` from the 18 container, `psql` into the 19 one), which suits dev data, or `pg_upgrade --link` from an image with both servers and pgvector built for each, which is faster on a large database. Each dev stack does this once: ace-rs's `ace-rs_postgres-data` and the site's own. The site's stack builds the same image through its Compose file, and `make stack-check` there fails until its postgres service follows ace-rs's. ace3's databases are MySQL and aren't involved.
- **The checks**, with no CI: `make test` against a 19 server (nextest and the doctests pass; `tools/sqlx-check` needs `.sqlx` prepared again, below), `make e2e` on a 19 stack (only the stack's start was run here, `--only none`; the comparison wasn't), `bin/check-coexistence`, and the site's `make test` and `make stack-check`.
- **Code changes found:** none in the code. `.sqlx/query-e9c99bfe...json` is prepared again on 19 (`cargo sqlx prepare --workspace`), which changes its last column's `nullable` from false to true. From then on `make check` passes against 19 and fails against 18, so the dev stacks move together with that commit. 19's own notes list nothing else ace-rs uses: no catalog column it reads was renamed, `standard_conforming_strings` is already on, and it doesn't use MD5 passwords, RADIUS or `json_array()`.

### Cuts to the core's end handling, ranked

Ranked by the share of an end each could remove, from the stamps' means above (eight samples at once, and `many_hosts.pcap`). Nothing here was built when this was written; 1 was then done in #29 (*The scans stopped inside the end's transaction (#29)*), 4 in #30 (*Lookups a task under the root's lock (#30)*), and 3's first two steps in #32 (*The statements an end sends under the root's lock (#32)*).

1. **The scan statements after every parser task's end** (`scans::cancel_for_task`): 2.4 to 2.9 ms of a declined parser end's 8.9 to 9.6 ms (27 to 30%) with the samples at once, 6.2 to 7.0 of 20.0 to 20.7 ms (31 to 34%) on `many_hosts.pcap`, and 3.7 to 10.8 ms of an end with a result. Postgres spends 0.014 ms on them. *The cut:* run the two updates only when the task has a scan, or run them as one statement inside the end's own transaction. *Saves* that latency on each parser end, and two connections taken from the pool. *Risk:* low. A task whose scan was queued or running must still have it cancelled, and inside the transaction it would roll back with the end. *Verify:* "after the last commit" for parser tasks falls to the lookups' 0.01 ms, and `tests/e2e/run --only scanners` and `scans::` pass.
2. **Getting a connection and `BEGIN`**: 2.3 to 2.8 ms of every end's mean with the samples at once (25 to 28% of a declined parser task's), 5.2 to 7.2 ms on `many_hosts.pcap`, and 10 to 11 ms at the median for a declined sandbox task there. Postgres spends 0.003 ms on `BEGIN`. *First, find it:* stamp the pool's acquire apart from `BEGIN` and log the pool's size and idle count at each, then try `max_connections` above 10 and the pool's check before handing out a connection turned off, one at a time. *Saves* up to that share if it is the pool. *Costs* more Postgres backends, each a few MB. *Verify:* the stage falls, and Postgres's CPU and the lock wait don't rise.
3. **The lock held for the core's turns.** The lock wait (21 to 48% of an end) shrinks only if each holder keeps the lock for less time. While another end waits for the lock, its holder is waiting for the core's next statement, idle in the transaction or reading it, in 56 to 66% of the samples with the eight at once (about ±4 points) and 46 to 53% on `many_hosts.pcap` (±2). That is the share of the contended hold, the hold someone waits behind; an uncontended hold wasn't sampled. A landing runs its statements one round trip at a time, and the core works between them. *The cut:* fewer round trips under the lock, by sending a landing's fixed writes together (one statement with CTEs, or a function), and reads that don't depend on the locked state done before the lock is taken. *Saves* up to that share of the contended hold, which the waiting ends wait out, so the lock wait would fall by up to about as much. A landing holds the lock 2.9 to 5.9 ms (mean). *Risk:* the eligibility decisions read under the lock now; a read moved out must not decide on state another end changes. It is the largest change of these. *Verify:* "under the lock, to COMMIT" falls for lookups and parser tasks with a result, the lock statement's mean falls in all classes, and the e2e comparison's report is unchanged.
4. **`pending_above`'s plan** on large roots: 1.2 s a run under the lock on `many_hosts.pcap` when the bad plan is chosen, 11 to 16% of the holders' samples in those sets, and 0 when it isn't. *The cut:* write it so the observable is looked up by `(root_id, id)` for each running task (an `EXISTS` on the observable inside, or the depth kept on the task), so no plan scans the root's observables per task. *Risk:* low; the statement's answer doesn't change. *Verify:* `measure --analyze`'s per-run means for it stay under a few ms in every run, sampled and not, across three fresh stacks, and `auto_explain` (`--pg-set`, as in this section) shows no call over a few ms. `hooks::load`'s statement for tasks with no result (300 ms a run on `many_hosts.pcap`) should be checked the same way.
5. **Ends of one root in one transaction.** A queue in the core per root, whose ends commit together under one lock and one `COMMIT`, would turn the lock queue into one holder's work. *Saves* the hand-overs between waiters and one WAL flush per end (the flush is 2 to 7% of the hold, `COMMIT` 0.24 to 0.43 ms an end). *Costs* an end's answer waits for the batch, and one end that fails must not fail the others (a savepoint each). It is more code than 1 to 4, and 3 takes most of the same time. *Verify:* as for 3, and the hold per end, from "under the lock" over the ends in a batch.
6. **`synchronous_commit = off` for an end's transaction.** *Saves* the WAL flush under the lock: the 2 to 7% of the holders' samples, about 0.2 ms an end. *Risk:* a crash of Postgres loses ends it had already answered. Their tasks come back when their leases run out and run again, so nothing is lost but the work. That weakens what an answered end means. Not recommended for this little.

Not a cut: `NOTIFY` (under 1%), and PostgreSQL 19.

## The scans stopped inside the end's transaction (#29)

Measured 2026-12-02, ace-rs at `729b394e` (HEAD) and that commit with #29's change, on the machine and setup of the baseline (ace3's stack up and idle, a site's dev stack in a restart loop), with PostgreSQL 19.0.

**The short answer.** The time a parser task's end spent after its commit was the core waiting for a connection from its pool, twice, not the two statements: the pool had all 10 of its connections open and none idle at the median acquire. The change sends no scan statement for a task with no scan still queued or running, and for one that has, stops it in the end's own transaction. "After the last commit" fell to 0.008 to 0.014 ms (the median in each class and root; the runs' medians 0.008 to 0.016) for parser tasks, as for lookups, and a parser task's end handling fell by 1.7 to 10.2 ms (median), beyond the spread in all but one class and root. No run's wall time or CPU moved beyond the spread.

**Where the time went.** `after-commit-instrumentation.patch`, on top of `instrumentation.patch` at `729b394e` only, stamps `scans::cancel_for_task` as it was: each of its two acquires taken apart from its statement, the pool's idle and open connections before each acquire, and `pinged` where the pool has pinged a connection it hands out (sqlx's `test_before_acquire`, through a `before_acquire` hook, so it also splits each transaction's "connection taken and `BEGIN`"). Means in ms for the two HEAD sets (first; second), at `--slots 8`:

| | Parser declined, eight at once | Parser with a result, eight at once | Parser declined, `many_hosts.pcap` | Parser with a result, `many_hosts.pcap` |
|---|---|---|---|---|
| After the last commit | 3.03; 2.57 | 4.04; 4.15 | 7.45; 5.44 | 11.80; 10.34 |
| After the last commit, median (range of the runs' medians) | 0.68 (0.54–0.99); 0.64 (0.63–0.67) | 1.74 (1.47–1.96); 1.52 (1.41–1.76) | 4.19 (3.57–5.40); 3.48 (2.75–5.06) | 7.63 (7.34–9.41); 7.84 (7.47–8.53) |
| The first acquire | 1.76; 1.42 | 2.19; 2.11 | 4.79; 3.29 | 6.43; 5.33 |
| Its statement | 0.10; 0.10 | 0.10; 0.10 | 0.09; 0.09 | 0.09; 0.08 |
| The second acquire | 1.06; 0.93 | 1.50; 1.70 | 2.45; 1.95 | 5.16; 4.83 |
| Its statement | 0.10; 0.09 | 0.09; 0.09 | 0.09; 0.09 | 0.09; 0.08 |
| Idle connections at the first acquire, median (mean) | 0 (1.05; 1.01) | 0 (0.49; 0.50) | 0 (0.38; 0.38) | 0 (0.04; 0.06) |

Every stamped end had 10 connections open, the pool's most (`DbConfig`'s default), and both acquires pinged an idle connection. The rest, from the commit to the first acquire, between the statements and from the second to the answer, was 0.002 to 0.14 ms. A statement is its round trip, 0.08 to 0.10 ms, of which Postgres spends about 0.009 (`pg_stat_statements`). So the time is the wait for one of the pool's 10 connections. That an acquire waits, not the ping or the runtime, is inferred from the idle count: no stamp sits between the pool's permit and its ping. The same wait is in each transaction's start: "connection taken and pinged" is all but 0.06 to 0.08 ms of "connection taken and `BEGIN`" in every class. That is #31.

**Why the statements were after the commit, and what the change keeps.** Nothing in the code or its history gives a reason; the statements ran after any end but a delay or a retry, for every task of a pool with a module that has scanners, scan or not. Moving them into the transaction has to respect the row locks the scans already take. A root's cancellation (`queue::cancel_root`) takes the root's row, its tasks', then their scans', so stopping the scans before the end takes the root's lock could deadlock with it; the change stops them after (`Worker::finish_in`). A scan's end (`ScanWorker::end_in`) and the reaper (`reap_scans`) take the scan's row, then wake its task (`wake_task`), whose `UPDATE` matches, and so waits on, only a delayed task's row. An end writes only a running task's row, so it and a scan's end don't wait on each other whichever of the scan's and the task's rows the end takes first (the review checked the reversed order with a SQL probe). The change takes the scan's first. What changes:

- A task with no scan to stop sends nothing for it. Whether it has one is read in the statement that already finds the task's root, before the root's lock: an `EXISTS` on `queue.scans` by `scans_by_task`. That statement's mean went from 0.014 to 0.020 to 0.022 ms in Postgres. No scan is queued for a running task except by its own delay, so the read can't miss one.
- A task that has one stops it in one statement, under the root's lock, so that end holds the root's lock one round trip longer (about 0.1 ms). These runs had no such task: `pg_stat_statements` counted 397 to 522 pairs of the old statements in a HEAD run and none in the change's.
- The scans are stopped with the end, and roll back with it, instead of in a request of their own once it committed.
- Every way a task ends through `finish_in` now stops its scans, not only an end through the lease API: a result the core rejects, and a task the core fails at its lease, which before left a scan running. A retried task that goes back to the queue still keeps its scan, as does a delay. A retry that ends cancelled had nothing to stop: its root's cancellation stopped its scans in the same transaction that asked the task to stop.

**The runs.** `tools/task-cost/measure` at `--slots 8` (8 parser and 8 sandbox slots, 16 lookups, 4 scanners), each collection a warm-up run and three kept runs, on three fresh stacks in the order HEAD, change, HEAD. Every kept run had every sample and every task done: 1,103 to 1,122 tasks with the eight samples, 1,689 on `many_hosts.pcap`. Median (range of the runs' medians), and the mean:

| Eight samples at once | HEAD | Change | HEAD again |
|---|---|---|---|
| `ace compare`'s seconds, each run | 11.4, 10.1, 10.1 | 10.6, 11.4, 12.4 | 10.6, 10.9, 11.6 |
| Postgres, core CPU-seconds, each run | 4.1, 3.7, 3.8; 2.5, 2.3, 2.5 | 3.9, 3.6, 3.5; 2.5, 2.3, 2.3 | 4.0, 3.7, 3.8; 2.5, 2.4, 2.5 |
| Parser declined (690): the end handled | 6.22 (4.89–9.25), mean 9.74 | 4.02 (3.35–5.03), mean 6.54 | 5.75 (5.39–7.01), mean 9.06 |
| its claim to the end answered | 28.73 (27.31–31.13), mean 34.81 | 27.20 (24.69–29.00), mean 30.47 | 28.72 (26.80–30.50), mean 33.00 |
| its time after the last commit | 0.68 (0.54–0.99), mean 3.03 | **0.010 (0.010–0.010), mean 0.011** | 0.64 (0.63–0.67), mean 2.57 |
| Parser with a result (483): the end handled | 17.77 (17.13–17.95), mean 20.75 | **12.77 (11.94–14.43), mean 16.42** | 16.20 (15.75–17.12), mean 20.80 |
| its claim to the end answered | 40.50 (39.01–41.83), mean 48.02 | 38.52 (34.16–43.43), mean 44.07 | 42.09 (41.30–43.31), mean 45.86 |
| its time after the last commit | 1.74 (1.47–1.96), mean 4.04 | **0.014 (0.014–0.016), mean 0.13** | 1.52 (1.41–1.76), mean 4.15 |
| Lookup (1,809): the end handled | 12.85 (12.44–13.56) | 12.90 (12.36–13.39) | 12.59 (12.47–12.86) |

| `many_hosts.pcap` | HEAD | Change | HEAD again |
|---|---|---|---|
| `ace compare`'s seconds, each run | 7.6, 7.6, 8.9 | 8.1, 7.3, 7.6 | 7.6, 8.1, 7.6 |
| Postgres, core CPU-seconds, each run | 5.4, 5.5, 6.3; 3.0, 3.0, 3.6 | 5.9, 5.2, 5.5; 3.1, 2.8, 2.9 | 5.4, 5.5, 5.7; 3.0, 3.0, 3.1 |
| Parser declined (774): the end handled | 22.92 (21.06–27.76), mean 23.46 | **14.79 (14.28–15.24), mean 14.39** | 20.39 (19.85–20.83), mean 19.19 |
| its claim to the end answered | 44.90 (40.21–52.26), mean 55.33 | **35.51 (33.80–36.51)**, mean 46.89 | 41.83 (39.09–43.14), mean 50.37 |
| its time after the last commit | 4.19 (3.57–5.40), mean 7.45 | **0.008 (0.008–0.008), mean 0.010** | 3.48 (2.75–5.06), mean 5.44 |
| Parser with a result (792): the end handled | 37.70 (35.84–40.45), mean 48.62 | **27.55 (26.89–28.29), mean 36.65** | 36.26 (34.68–38.01), mean 45.56 |
| its claim to the end answered | 70.91 (67.13–85.30), mean 92.31 | 60.18 (56.93–64.96), mean 81.59 | 66.02 (64.75–69.46), mean 87.42 |
| its time after the last commit | 7.63 (7.34–9.41), mean 11.80 | **0.013 (0.012–0.013), mean 0.015** | 7.84 (7.47–8.53), mean 10.34 |
| Lookup (3,189): the end handled | 19.38 (18.31–22.34) | 19.56 (18.24–21.28) | 18.29 (17.68–19.53) |

In bold, the figures whose runs' medians lie outside both HEAD sets' ranges. The 0.13 ms mean after the commit for a parser task with a result, with the eight samples, is a tail: 37 of the 3,382 ends in the change's kept runs took over 1 ms after their commit, up to 6.9 ms, and the slowest were `archive` and `email_analyzer` results. A landing removes the uploads of the files its result added once it has committed (`Api::land`), a call to the bucket, which is likely that tail; it is inferred from those ends' modules and wasn't stamped. HEAD's after-commit time holds the same removals. The end's handling fell for every parser class by about what was after the commit; for a declined task with the eight samples the change's range (3.35 to 5.03 ms) overlaps the first HEAD set's (4.89 to 9.25), and its mean fell from 9.74 and 9.06 to 6.54. A parser task's claim to its end answered fell beyond the spread only for a declined task on `many_hosts.pcap`; elsewhere its range overlaps HEAD's. The stages before the commit didn't move beyond the spread: the connection taken and `BEGIN` (a declined parser end's mean: 2.51 and 2.28 ms at HEAD, 2.36 with the change; 6.31 and 5.53 against 5.93 on `many_hosts.pcap`), the root's lock statement, and the work under it. So taking 2 fewer connections from the pool per parser end didn't shorten the others' wait for one by as much as these stamps can see. No run's wall time moved beyond the spread: HEAD's runs took 10.1 to 11.6 s with the eight samples and 7.6 to 8.9 s on `many_hosts.pcap`, the change's 10.6 to 12.4 s and 7.3 to 8.1 s, and `ace compare` moves in steps of about 0.25 s. Nor did Postgres's CPU or the core's.

```sh
git apply tools/task-cost/instrumentation.patch tools/task-cost/after-commit-instrumentation.patch   # at 729b394e
make prebuilt && cp -a target/prebuilt target/prebuilt-head
git apply -R tools/task-cost/after-commit-instrumentation.patch tools/task-cost/instrumentation.patch
# with the change: instrumentation.patch alone, make prebuilt, cp -a target/prebuilt target/prebuilt-change
for set in head-a:prebuilt-head change:prebuilt-change head-b:prebuilt-head; do
  rm -rf target/prebuilt && cp -a target/${set#*:} target/prebuilt
  docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label i29-${set%%:*}-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label i29-${set%%:*}-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
done
```

**What these numbers include.** The instrumented builds; HEAD's carried `after-commit-instrumentation.patch` too, whose explicit acquires do what `execute(db.pool())` did and whose `before_acquire` hook adds a stamp to every acquire. The change's build had no such hook. `pg_stat_statements` was loaded for every collection. The stacks' databases held each collection's roots on top of the last, and each stack started empty. Not measured: an end that stops a scan, which no run had (the tests cover it, below), 4 slots, and a pool larger than 10 connections (#31).

**The tests.** `lease_api::a_task_with_no_scan_ends_without_a_statement_on_the_scans` counts the statements that update `queue.scans` with a statement-level trigger, over a skipped end of a task whose root's other task waits for a queued scan, and a failed end on another root: 4 at HEAD before the sibling was added (it failed there), 0 with the change. `lease_api::a_task_that_ends_while_its_scan_waits_or_runs_stops_the_scan` checks that a delay leaves a queued scan as it was, that an end from a worker that doesn't hold the lease gets `LeaseLost` and leaves it too, that failing the task cancels it so no pool takes it, that on a root with two scanning tasks ending one stops its own scan and leaves the other's running scan alone, that ending the second asks its scanner's pool to stop at its renewal, and that a result the core rejects (422) fails its task and cancels its scan. Each new case was shown to fail under a mutation: the cancel committed in a transaction of its own (the lease-lost case: the scan was cancelled), the `EXISTS` on the root rather than the task (1 statement instead of 0), the cancel's `UPDATE` on the root rather than the task (the other task's running scan was asked to stop), and the cancel moved back into `end_in` after the end committed (the rejected task's scan stayed queued).

`make e2e PREBUILT=1 ARGS="--only compare,scanners"` on the change (not instrumented) passed every check: 474 samples compared, none failed, 8,295 differences and 0 unexplained, and the scanners check's phishkit and js-deobfuscator scans completed through the queue, a cancelled root's scanner was killed, and an abandoned scan was reported.

## Lookups a task under the root's lock (#30)

Measured 2026-12-02, ace-rs at `0346aaea` (HEAD) and that commit with #30's change, on the machine and setup of the baseline (ace3's stack up and idle, a site's dev stack in a restart loop), with PostgreSQL 19.0.

**The short answer.** `tree::pending_above` and `hooks::load`'s tasks with no result each joined a root's tasks to its observables or results. When the planner plans a call for a root that the tables' statistics don't hold yet, it estimates that root at one row in each table. On that estimate it picked a nested loop whose inner side scans the root by `root_id` alone and checks the observable or result as a join filter, so each task read every observable or result of the root. Both statements now look each task's observable or result up by its key in a subquery, which Postgres runs as a subplan rather than a join, so they read one row a task whatever the plan. On `many_hosts.pcap` with the lock samplers running, `pending_above` fell from 19.6 to 24.2 ms a call (51 calls a run, about 1.1 s a run under the lock) to 0.66 to 0.72 ms. The tasks with no result fell from 27 to 36 ms a call in 8 of HEAD's 12 runs on that root to 0.69 to 0.90 ms in all six of the change's. A run's wall time didn't move beyond the spread.

**Why the plan goes bad.** `auto_explain` on a fresh stack running HEAD (a collection of the eight samples, then `many_hosts.pcap` with `--statements --locks` and `auto_explain.log_min_duration = '5ms'`) logged every slow call of both statements with the same shape. `pending_above` read 893 queued tasks, and for each one it scanned the root's 218 observables by `observables_in_root` with only `root_id` in the index condition, with `o.id = t.observable_id` as a join filter: 103,813 buffer hits and 23 ms. The tasks with no result read 1,687 done tasks, and for each one scanned the root's 764 results by `results_one_per_module` on `root_id` alone, with 1,288,238 rows removed by the join filter: 52 ms. Both plans carried the root's uuid as a literal in their index conditions, so they were custom plans, made for the root at hand. The estimates explain it. Each side of the join was estimated at one row (`rows=1`), and on that estimate the scan by the root alone costs what the scan by the root and id costs, so the planner kept the scan by the root alone. Postgres keeps a parameterized scan only when it is cheaper than the unparameterized one, so a tie goes to the scan by the root; that rule is from the planner's source, not checked here. The one-row estimate comes from the statistics: after the collections the stack held 36 roots, and `pg_stats` for `root_id` in each table listed all 36 among its most common values, their frequencies summing to 1. A root not in that list is then estimated at no rows, which the planner raises to one. Each new root is absent until autovacuum analyzes the table after it starts, and an analyze within a run puts it in. That is why a run on the same stack can have either plan. Which runs get the bad one depends on when autovacuum analyzed the tables. Why the samplers made the bad `pending_above` plan likelier (all 6 sampled HEAD runs here, none of the 6 unsampled) wasn't found.

A generic plan, the one a prepared statement gets after its first five runs when the planner judges it no costlier, estimates any root at the table's rows over its distinct roots, hundreds of rows here. HEAD's generic plans were good in every case below. sqlx prepares each statement, but a custom plan estimated at one row looks cheaper than the generic one, so the plan cache keeps choosing custom plans. That is inferred from the captured plans, which were all custom.

In production, with more roots than the 100 most common values the statistics keep, a root missing from them is estimated at the mean of the roots outside the list. That is usually more than one row, so the flip is less likely there; it wasn't measured.

**The plans, on 19.** `tools/task-cost/root-plans.sql` makes two copies of a `many_hosts.pcap` root on that stack, in a transaction that rolls back: one as `pending_above`'s slow call found it (218 observables, 986 tasks, 893 of them queued), and one whole, every task done, as `hooks::load` and eligibility read it. It explains each statement, HEAD's and the change's, with `plan_cache_mode` forced to a custom plan and then a generic one, first with the copies unknown to the statistics and again after `ANALYZE`. The rollback doesn't undo all of that `ANALYZE`. The column statistics it wrote roll back with it, but the tables' row and page counts in `pg_class`, which `ANALYZE` writes in place, keep the copies' rows until the tables are analyzed again (checked on 19 with a table of 1,000 rows: 6,000 after 5,000 inserted, analyzed and rolled back, with its most common values unchanged). So run it on a stack whose estimates no longer matter. Shared buffer hits, and ms:

| | Stale, custom | Stale, generic | After ANALYZE, custom | After ANALYZE, generic |
|---|---|---|---|---|
| `pending_above`, HEAD | **96,491, 40.6** | 1,912, 0.65 | 15, 0.09 | 1,912, 0.50 |
| `pending_above`, the change | 1,918, 0.63 | 1,912, 0.62 | 1,912, 0.53 | 1,912, 0.51 |
| the tasks with no result, HEAD | **1,128,110, 152.4** | 1,098, 0.70 | 1,098, 0.66 | 1,098, 0.55 |
| the tasks with no result, the change | 4,564, 1.48 | 4,412, 1.52 | 4,412, 1.30 | 4,412, 1.27 |
| eligibility's tasks of a root (`rerun!`), HEAD | **175,000, 35.0** | 1,045, 0.72 | 70, 0.41 | 1,045, 0.72 |
| eligibility's tasks of a root, the change | 45, 0.22 | 44, 0.20 | 44, 0.21 | 44, 0.20 |

HEAD's bold plans are the bad shape, a scan of the root by `root_id` alone on the inner side of a nested loop; every other plan reads one row a task or uses a hash join. The copy's rows aren't marked all-visible yet, so HEAD's tasks with no result fetched each index entry from the heap (1.3 million heap fetches) and took 152 ms, where the stack's own runs took 27 to 36. The change's plans are bounded with any estimate: the outer side reads the root's tasks, by `tasks_by_root` or `tasks_one_per_module`, and the subplan reads at most one row a task through a unique index on the whole key. They cost more than HEAD's best plan. With fresh statistics HEAD's custom `pending_above` read only the one shallow observable and its tasks (15 hits, 0.09 ms), where the change reads every unfinished task (0.53 ms). HEAD's hash anti-join for the tasks with no result took 0.55 to 0.70 ms, the change's lookups 1.3 to 1.5 ms. That is the price of a plan that can't read the root once per task: at 51 and 4 calls a run on `many_hosts.pcap`, about 25 ms and 3 ms a run at most, against 1.1 s and 0.1 s for the bad plans.

The third row is a statement #30 didn't name. `auto_explain` caught it with the same plan shape: `Orchestrator::queue_eligible`'s read of the root's tasks with their observables' `changes` (100 tasks against 321 observables, 32,164 rows removed by the join filter). Its observable is now a subquery too, which the planner runs only for a task that ended incomplete, and the read is `orchestrator::root_tasks`, so a test can count its rows. In the stack runs below it didn't move beyond the spread (0.12 to 0.55 ms mean a call at HEAD, 0.13 to 0.32 with the change, 1,225 calls a run). Those means are what a read of a whole 1,689-task root costs: the read is scoped to a landing's observables (`Scope::Observables`), but its `$2::bigint[] IS NULL OR t.observable_id = ANY($2)` can't go into the index condition of a generic plan, nor of a custom plan on a root the statistics don't hold, so it reads the whole root's tasks either way (#38; split into scoped and unscoped statements later in *Scoped and unscoped eligibility reads (#38)*).

**Settling a landing's files, once a landing.** With the per-task lookup, `pending_above` reads every unfinished task of the root when it answers no, and `Orchestrator::take_kept_types` asked it once for each file whose path it would settle, under the root's lock, with the same modules each time. HEAD's plan with fresh statistics started from the few shallow observables instead. The change reads the depth of the shallowest observable with an unfinished task once a landing (`tree::shallowest_pending`), and `tree::settle_paths` settles each file at that depth or shallower: the files `pending_above` would let settle, since settling a path queues no task. `pending_above` itself stays for the lease's `path_settles`, which asks for one file. `tools/task-cost/settle-paths.sql` measures the statements on a scratch database of the dev stack's PostgreSQL 19.0, each a copy of the tests' migrated template: five finished roots of 2,000 observables, analyzed, then a root of 20,000 observables with 29,997 queued tasks, explained before the tables are analyzed again (stale) and after (fresh). It runs on two such roots: one with no task shallower than depth 3, where `pending_above` for depth 2 answers no and reads the most, and one with a queued task on its depth-0 observable as well (`-v pending_above=1`), where it answers yes and may stop at that task. Measured on 2026-12-02, three runs of each root, each on a new database. Each cell is the shared buffers the statement read, the same in all three runs, then the median ms and the range:

| | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| Nothing pending above: `pending_above`, HEAD, a file | 17,019,898; 29,398 (29,312 to 29,595) | 61,297; 21.5 (20.3 to 24.6) | 701; 1.24 (1.18 to 1.41) | 61,297; 20.0 (18.8 to 21.3) |
| `pending_above`, the change, a file | 100,820; 24.1 (24.1 to 27.1) | 61,297; 21.6 (21.0 to 24.6) | 61,297; 20.9 (18.3 to 21.0) | 61,297; 21.0 (18.3 to 22.0) |
| `shallowest_pending`, a landing | 100,820; 27.7 (26.7 to 28.6) | 61,297; 22.2 (21.5 to 25.2) | 61,297; 21.6 (21.3 to 21.7) | 61,297; 21.3 (19.1 to 21.7) |
| A task pending above: `pending_above`, HEAD, a file | 9; 0.04 (0.04 to 0.04) | 61,301; 20.9 (19.7 to 21.3) | 238; 0.50 (0.40 to 0.68) | 61,301; 20.4 (12.4 to 23.2) |
| `pending_above`, the change, a file | 7; 0.03 (0.03 to 0.03) | 61,301; 21.3 (20.9 to 21.6) | 61,301; 21.1 (19.4 to 21.7) | 61,301; 18.2 (18.1 to 20.6) |
| `shallowest_pending`, a landing | 102,058; 28.5 (24.8 to 28.7) | 61,301; 22.3 (22.1 to 22.4) | 61,301; 21.7 (21.6 to 21.8) | 61,301; 21.4 (18.7 to 21.8) |

The times are `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)`'s execution times, which count the rows of each node and so run somewhat slower than the statement alone, and every buffer was already in shared buffers (no run read one from disk): they compare the statements with each other, not with a cold landing.

So on this root a landing that settles N files read about 61,000 to 101,000 buffers N times with the change as it was, and reads them once now: 21 to 29 ms a landing. HEAD's best plan, with fresh statistics and a custom plan, read 701 buffers a file, 1.2 to 1.4 ms, and with a task pending above 238 buffers, 0.4 to 0.7 ms. Against it, the one read costs what about 17 to 22 files cost with nothing pending above, and about 43 to 57 with a task pending above, where `shallowest_pending` still reads every unfinished task and HEAD's fresh plan stopped at the first. It stays bounded where HEAD's stale plan took 29 s a file. The read's cost still grows with the root's unfinished tasks; keeping each task's depth on its row, so the read needs no observable at all, is #40. `root_plans::settling_files_reads_the_unfinished_tasks_once` counts the task rows read settling one file and ten, on a root of 20 unfinished tasks that the statistics don't hold: 20 and 20 now, and 20 and 200 with `pending_above` asked for each file, which failed it. The stack runs below were taken before this, with `pending_above` asked once a file.

**The other joins of a root's tasks to its observables.** Three more statements join `queue.tasks` to `analysis.observables` on the root and the observable. None of them runs under the root's lock, and `auto_explain` didn't catch any of them over 5 ms.

- `tree::held_back`'s walk below a file that runs last, now `tree::last_pending_below`, which the lease calls on its own connection. It is filtered by the root, so it can take the shape. On a root the statistics don't hold, HEAD's plan for it read the file observables of every root by `observables_by_value` (`type = 'file'`) and kept the root's, instead of reading the root's tasks: 27 rows read, and 1,027 on the same root with 1,000 more files. The task's observable's type is now a subquery by `(root_id, id)`, as above: 44 rows read either way. This statement's recursive walks, below and above the file, have the shape too, and keep it (below, *Statements found*); #36 fenced them later (*The recursive walks fenced (#36)*).
- The crash list (`crashes::failed_tasks`, extracted from `Service::crashes` so a test can read its rows; ace-service exports it only under its `testing` feature, which its own tests turn on, since it checks no permission). Filtered by a root, a custom plan folds `$2 IS NULL OR t.root_id = $2` to the root, and on a root the statistics don't hold HEAD scanned the root's observables by `root_id` alone for each failed task: 251 rows read for a root of 20 failed tasks, and 20,251 with 1,000 more observables. Unfiltered, it walks `tasks_failed` across every root, and there is no root to scan by. The observable's type and value are now two subqueries by `(root_id, id)`: 80 rows read either way. It runs for a page of the crash list, not under the lock.
- `takes::audit_report` keeps its join. It has no root filter: it reads every root's declined tasks (`t.declined IS NOT NULL`). With no constant root, the planner can't scan the observables by a root alone. The inner side of its join is either a lookup by each task's `(root_id, id)` or a whole-table scan for a hash join, bounded by the table and not multiplied by the tasks. The crash detail (`crashes::detail_in`) keeps its join for the same reason: it reads one task by its id.

A note on reading the shape in a plan: the planner knows `(root_id, id)` is unique, so a nested loop stops scanning the root's observables at a task's own. A scan by the root alone reads up to the task's observable in id order, not always the whole root. The scaling tests put the tasks after the extra rows in id order, so that HEAD's plans read them.

**Statements found.** A grep of `crates/*/src` for statements joining two of a root's tables, then read one by one, and the review of this change found these others that filter by a constant root and join on part of a key the planner could drop from the inner scan. None is changed here, and none was caught over 5 ms in the runs. The estimate behind them all, a root the statistics don't hold estimated at one row, is #37; the recursive walks are #36, `last_pending_below`'s walk #39, and eligibility's scoped read of a root's tasks #38:

- Recursive walks that join the walk's rows to the root's results or additions by `r.root_id = $1 AND r.observable_id = walk.observable_id`: `tree::held_back`'s (`last_pending_below`'s) below and above, the YARA rules below an observable (`tree.rs`, `jsonb_array_elements(r.details -> 'scan_results')`), the observables of some types below one (`tree.rs`, `WHERE o.type = ANY($3)`), the email ancestors' parts (`tree.rs`, `ORDER BY r.id DESC LIMIT 1`) and `takes`' walk up a file's parents. On the HEAD `explain` above, `held_back`'s walk below scanned the root's results by `root_id` alone for each step (`Join Filter: (below.observable_id = r_1.observable_id)`). A step's results are several rows, so a scalar subquery doesn't fit; a `LATERAL` subquery that Postgres can't pull up into the join would. (#36 fenced them so; *The recursive walks fenced (#36)*.)
- `Orchestrator::show_types`'s files with their type step (`orchestrator.rs`, `LEFT JOIN queue.tasks t ... AND t.module = $3`), under the root's lock at a landing: the root's file observables joined to their tasks.
- `type_step`'s kept types (`type_step.rs`, `JOIN analysis.files f ON f.root_id = o.root_id AND f.observable_id = o.id AND f.analyzed`), under the lock.
- `Orchestrator::take_kept_types`'s files with no settled path and no type step (`orchestrator.rs`, the query before `settle_paths`): the root's file observables with a `NOT EXISTS` on their tasks and one on their files, the anti-join shape of HEAD's tasks with no result. Under the lock.
- `takes::origins`, the walk up a file's parents with each one's addition, result and parent, which `takes::held` reads under the lock. (#36 fenced it; *The recursive walks fenced (#36)*.)
- The root's relationships with their targets (`tree.rs`, on `(root_id, type, value_hash)`, twice).
- `ace-search`'s documents: a root's results and additions with their observables (`documents.rs`, twice).
- `ace-service`: an alert's work, its pending tasks with their observables (`alert_work.rs`); the detections with their observables, of the detection points list filtered by a root (`detection_points.rs`) and of routing (`routing.rs`); the remediation timeline's observables with their relationships (`remediation_timeline.rs`).

The other statements that join a root's tables filter by a task's or a result's id, by a list of roots (`= ANY($1)`), or by no root, and the rest join by a primary key (`r.id = a.result_id`, `o.id = t.observable_id`), so the planner can't scan by a root alone.

**The change.** `pending_above` reads the root's unfinished tasks of the modules not left out, and compares `(SELECT o.depth FROM analysis.observables o WHERE o.root_id = t.root_id AND o.id = t.observable_id)` with the file's depth; `shallowest_pending` takes the least of the same subquery once a landing, for `settle_paths`. The tasks with no result, now `hooks::tasks_without_result`, keep each done task whose `(SELECT true FROM analysis.results r WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id AND r.module = t.module)` is null. `tree::last_pending_below` compares the observable's type in the same way, `orchestrator::root_tasks` reads the observable's changes so, and the crash list reads the observable's type and value in two such subqueries. Postgres turns an `EXISTS` or a join into a join it can reorder, and doesn't turn a scalar subquery into one, so the lookup by the whole key stays one lookup a task. No index was added: `observables_in_root` and `results_one_per_module` are unique on the keys the subqueries use, so no migration is needed. The answers are the same: an observable's depth, type and value are never null, a task's observable always exists (the foreign key), and at most one result matches a task's key.

**The tests.** `root_plans::pending_above_reads_the_same_rows_however_many_observables_the_root_has`, `root_plans::the_tasks_with_no_result_read_the_same_rows_however_many_results_the_root_has`, `root_plans::the_walk_below_reads_the_same_rows_however_many_files_the_root_has`, `root_plans::the_rerun_read_reads_the_same_rows_however_many_observables_the_root_has` and, in ace-service's tests, `a_roots_crashes_read_the_same_rows_however_many_observables_it_has` analyze three finished roots. Each then makes a root the statistics don't hold and counts the rows the statement reads on a fresh connection (`pg_stat_xact_user_tables`, sequential and index-only scans off, as in eligibility's scaling test), for that root and for one with 1,000 more observables, results or files. The rerun read's root has 20 tasks that ended incomplete, after the extra observables in id order. With the change: 40 and 40 rows, 30 and 30, 44 and 44, 40 and 40, 80 and 80. On HEAD's statements: 442 and 20,442, 175 and 10,175, 27 and 1,027, 232 and 20,232, 251 and 20,251, and each test failed. `root_plans::the_lookups_answer_as_the_joins_did` compares the four ace-core statements with HEAD's text over 40 generated roots. Each has up to 40 files and addresses at depths 0 to 4, most added by an earlier observable's result and some by two, with tasks in every state, of three modules and the type step, and results with and without tasks. Their tasks ended incomplete or not and were seen at various counts of their observables' changes. It checks `pending_above` at each depth from 0 to 5 with four sets of modules left out, the walk below from every observable with three sets of modules that run last, the rerun read of the whole root and of every other observable, on a new pass and not, the files `settle_paths` settles against those `pending_above` lets settle one at a time, and the tasks with no result row for row in order. `the_crash_lists_lookups_answer_as_its_join_did`, in ace-service's tests, compares the crash list with HEAD's text over four roots with failed tasks of two modules, with and without the root and module filters, three cursors and three page sizes, row for row. The existing tests pass unchanged.

**The runs.** `tools/task-cost/measure` at `--slots 8`, each collection a warm-up run and three kept runs, on three fresh stacks in the order HEAD, change, HEAD, each with `instrumentation.patch` applied for its build. Every kept run had every sample and every task done: 1,103 to 1,124 tasks with the eight samples at once, 1,689 on `many_hosts.pcap`. The `-locks` collection is the same root again with the lock samplers, which slow a run by 20 to 30% (*The core's end handling at 8 slots, and PostgreSQL 19 (#27)*) and under which HEAD's bad `pending_above` plan showed:

```sh
git apply tools/task-cost/instrumentation.patch && make prebuilt && git apply -R tools/task-cost/instrumentation.patch
cp -a target/prebuilt target/prebuilt-head    # at 0346aaea; then the same with the change, to target/prebuilt-change
for set in head-a:prebuilt-head change:prebuilt-change head-b:prebuilt-head; do
  rm -rf target/prebuilt && cp -a target/${set#*:} target/prebuilt
  docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label i30-${set%%:*}-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label i30-${set%%:*}-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
  tools/task-cost/measure --label i30-${set%%:*}-big-locks --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements --locks
done
```

The two statements, each run's calls and mean ms a call (`pg_stat_statements`):

| | HEAD | Change | HEAD again |
|---|---|---|---|
| Eight at once: `pending_above` | 97 to 126 calls, 0.05, 0.05, 0.06 | 114 to 121, 0.03, 0.04, 0.03 | 109 to 113, 0.04, 0.04, 0.04 |
| Eight at once: the tasks with no result | 13 calls, 0.08, 0.87, 0.71 | 13, 0.15, 0.14, 0.14 | 13, 0.84, 0.87, 0.94 |
| `many_hosts.pcap`: `pending_above` | 51 calls, 0.55, 0.85, 0.61 | 51, 0.58, 0.65, 0.56 | 51, 0.64, 0.55, 0.54 |
| `many_hosts.pcap`: the tasks with no result | 4 calls, **27.46, 31.79**, 0.53 | 4, 0.75, 0.69, 0.70 | 4, **36.19, 34.52**, 0.45 |
| Sampled: `pending_above` | 51 calls, **21.65, 20.97, 24.16** | 51, 0.68, 0.66, 0.72 | 51, **21.48, 19.56, 23.74** |
| Sampled: the tasks with no result | 4 calls, **29.63**, 0.48, **26.87** | 4, 0.80, 0.69, 0.90 | 4, **30.12**, 0.46, **28.53** |

In bold, HEAD's bad plans. A call of either now costs under 1 ms in every run, sampled or not, on all three stacks. With the eight samples, the tasks with no result took 0.7 to 0.9 ms at HEAD in 5 of 6 runs and 0.14 to 0.15 with the change. That is likely the same plan on roots of about 140 tasks; `auto_explain` logged only calls over 5 ms, so it wasn't captured.

The end handled and the run, median (range of the runs' medians), with the mean:

| `many_hosts.pcap` | HEAD | Change | HEAD again |
|---|---|---|---|
| `ace compare`'s seconds, each run | 7.6, 8.6, 8.4 | 7.6, 7.4, 7.4 | 7.3, 9.1, 7.4 |
| Postgres, core CPU-seconds, each run | 5.4, 6.1, 5.7; 2.9, 3.2, 3.1 | 5.4, 5.2, 5.2; 3.0, 2.9, 2.8 | 5.3, 6.1, 5.2; 2.8, 3.4, 2.8 |
| Parser with a result (792): the end handled | 28.90 (27.42–30.73), mean 40.42 | 27.93 (27.61–28.87), mean 37.03 | 27.39 (26.92–28.11), mean 35.81 |
| its time under the lock, to `COMMIT` | 4.05 (3.97–4.29), mean 6.47 | 3.82 (3.61–3.96), mean 5.43 | 3.87 (3.79–4.09), mean 5.67 |
| Lookup (3,189): the end handled | 19.53 (18.93–20.01) | 18.60 (18.19–19.19) | 19.35 (18.08–21.22) |
| Parser declined (774): the end handled | 15.15 (14.47–15.79) | 14.74 (14.26–15.20) | 15.34 (14.82–15.82) |

| `many_hosts.pcap`, sampled | HEAD | Change | HEAD again |
|---|---|---|---|
| `ace compare`'s seconds, each run | 9.1, 9.4, 11.9 | 7.9, 8.1, 9.4 | 9.9, 9.1, 9.6 |
| Postgres, core CPU-seconds, each run | 8.1, 8.6, 10.7; 3.0, 3.2, 3.7 | 7.0, 7.4, 8.0; 2.9, 3.1, 3.1 | 8.7, 8.0, 8.7; 3.2, 2.9, 2.9 |
| Parser with a result (792): the end handled | 36.20 (32.26–44.89), mean 73.06 | 34.11 (30.71–38.61), mean 43.47 | 33.89 (31.97–35.44), mean 69.17 |
| its time under the lock, to `COMMIT` | 5.09 (4.41–6.46), mean 11.79 | 4.61 (4.36–4.95), mean 6.44 | 4.66 (4.43–4.92), mean 10.54 |
| its root's lock statement (the wait) | 13.92 (12.55–17.35), mean 24.00 | 13.31 (12.73–15.06), mean 16.30 | 12.48 (11.78–13.39), mean 30.60 |
| Lookup (3,189): the end handled | 23.38 (20.33–28.65), mean 32.44 | 22.94 (21.23–25.61), mean 26.28 | 22.78 (21.60–23.76), mean 27.56 |

With the eight samples at once no figure moved beyond the spread: `ace compare` took 10.3 to 12.4 s at HEAD and 11.4 to 11.6 s with the change, Postgres used 3.5 to 4.0 CPU-seconds and 3.6 to 3.8, and every class's end handled overlaps.

So the lock is held for less time where the bad plans ran. A parser task with a result, whose landing settles the file paths and reads the whole tree when a hook falls back, held the root's lock 6.44 ms on average with the change in the sampled runs, against 11.79 and 10.54 at HEAD, and its wait for the lock averaged 16.30 ms against 24.00 and 30.60. The medians overlap: the bad plans are 55 calls a run of about 1,700 ends, so they move the tail and the mean, not the typical end. Without samplers the means fell by about a millisecond (6.47 and 5.67 to 5.43 under the lock), within the spread. Neither a run's wall time nor its CPU moved beyond the spread. The sampled runs took 7.9 to 9.4 s with the change against 9.1 to 11.9 s at HEAD, and Postgres used 7.0 to 8.0 CPU-seconds against 8.0 to 10.7, but HEAD's two sets differ from each other by as much, and `ace compare`'s seconds move in steps of about 0.25 s. The unsampled runs took 7.4 to 7.6 s against 7.3 to 9.1 s.

**What these numbers include.** The instrumented builds. `pg_stat_statements` was loaded for every collection, and the `-locks` collections ran the samplers, which slow what they watch. Each stack's database held its collections' roots on top of each other, starting empty, so the statistics held every root among their most common values throughout, as the bad plan needs. The plans table is from one stack, after an `auto_explain` collection on HEAD; its times are single runs, and the buffer hits are the figure to compare. Not measured: a database with more roots than the statistics' most common values, where the estimate for a new root differs; 4 slots; and the other statements that join a root's tasks to its observables.

**The e2e comparison.** `make e2e PREBUILT=1 ARGS="--only compare"` on the change (not instrumented) compared all 474 samples with none failed: 8,295 differences, 0 unexplained, the same count as #29's run on its change. Run again with the held_back and crash list statements changed too: 474 samples, none failed, 8,296 differences, 0 unexplained; and once more with `settle_paths` and `root_tasks`: 474 samples, none failed, 8,301 differences, 0 unexplained. The reports weren't diffed against each other. Explained differences have varied between runs before (*A narrower load for `hooks::pre` (#22)*, *The e2e comparison*), and the equivalence tests cover what this change could alter, but these five more weren't checked.

## The recursive walks fenced (#36)

Measured 2026-12-05, ace-rs at `4f364f21` (v0.7.8-g94, HEAD) and that commit with #36's change, on the dev stack's PostgreSQL 19.0.

**The short answer.** Each recursive step of `tree::last_pending_below` (its walks below and above), `tree::yara_rules_below`, `tree::observables_below`, `tree::carrying_email` and `takes::origins` now reads its observable's results or additions in a `LATERAL (... OFFSET 0)` subquery, as `hooks.rs` does, so a step is an index lookup by `(root_id, observable_id)` whatever the planner estimates for the root. `yara_rules_below` also walks only when the root has a YARA result at all. On a database of 100 roots or fewer, such as a new deployment or the dev stack, HEAD's plans for a root the statistics don't hold read the root at each step: on a 3,760-observable tree, `last_pending_below`, `observables_below` and `yara_rules_below` each took about 1.1 s and read 55,000 to 79,000 rows; the change takes 9 to 14 ms. On a database of 474 roots, HEAD's plans were already bounded. There the change helps `takes::origins`, the one walk under the root's lock. It matches HEAD for `last_pending_below`, `carrying_email`, and `yara_rules_below` on a root without a YARA result. It costs more in two walks, both outside the lock (*What the change costs*). `observables_below` reads about 19% more buffers and takes 1.0 to 1.3 ms on `many_hosts.pcap` and 8.7 to 12.3 ms to 11.3 to 13.5 ms on the larger tree. `yara_rules_below` on a root with a YARA result reads about 45% more buffers: 4,698 to 6,799 and 0.89 to 1.02 ms to 1.28 to 1.46 ms on `many_hosts.pcap`, 46,893 to 67,884 and 8.8 to 12.2 ms to 12.6 to 14.9 ms on the larger tree (medians).

**The tests.** `root_plans::the_walks_read_the_same_rows_however_large_the_root` analyzes three finished roots, each with additions, so every table's statistics list each root among their most common values. It then makes a root they don't hold: a chain of 20 files, each one's YARA result adding the next, an email result on the first adding the second, and 20 queued tasks elsewhere; and the same root with 1,000 more files, each with a result of its own, all added by one address's result. It runs each walk on a fresh connection, under a custom plan and a generic one, with sequential and index-only scans off, and counts the rows read from each table (`pg_stat_xact_user_tables`). No table may read more than 10 rows more on the larger root, except `analysis.observables` for `origins` under a custom plan, which may read the larger root's observables once (the count is read from the fixture): there the files the walk starts from are found among the root's every observable, the start read #37 leaves. On HEAD's SQL it fails for every walk, for example `YaraRulesBelow, Custom, analysis.results: 43, 20440` and `Origins, Custom, analysis.result_additions: 420, 20420`. `root_plans::the_yara_rules_of_a_root_without_scans_are_read_without_a_walk` makes the same roots with their YARA results changed to another type and allows `yara_rules_below` at most 5 rows of results and additions, under both plans; without the check it read 481 results and 2,140 additions on the smaller root and failed. `root_plans::the_walks_answer_as_the_joins_did` compares each walk with HEAD's SQL over generated roots.

Each fence was taken out alone (its `OFFSET 0` deleted, the test run, the change reverted with `git apply -R`, and the container's copy of the file checked by its SHA-1 before each build). The test went red for 11 of the 13: both of `last_pending_below`'s steps, `yara_rules_below`'s step and its results, `observables_below`'s step and its observables, `carrying_email`'s step and its additions, and `origins`' step additions, step observable and the parents at its end. For `origins`' file rows and additions at its end, deleting `OFFSET 0` alone left the test green: the planner pulls the subquery up and still looks each row up by its key. Turning either back into a plain join, as HEAD had it, turns it red, three runs of three: the file rows as a join read the larger root's observables once more under a generic plan (`analysis.observables: 80, 1080`), and the additions as a join read its additions once more under both plans (`analysis.result_additions: 40, 1040`). So both fences stay; the test catches the join they replace, not the fence's removal alone.

**The plans.** A scratch database on the dev stack's PostgreSQL, made from the tests' migrated template with the e2e stack's `analysis` and `queue` rows copied in after `make e2e PREBUILT=1 ARGS="--only compare --keep"` on the change: 474 roots, 9,560 observables, 30,659 results, 12,633 additions, 50,054 tasks. Autovacuum was turned off on those four tables, then the database was analyzed, so each `root_id` column's statistics list 100 most common roots. A second base is a copy of it cut to 90 roots and analyzed, so the statistics list every root and a root they don't hold is estimated at one row, as on a new deployment or the dev stack. Each run copies these into a base as new roots the statistics don't hold, with `session_replication_role = replica`:

- *one*: `many_hosts.pcap`, the run's largest root: 376 observables, 1,221 results, 572 additions, 1,740 tasks, no YARA results.
- *ten*: ten copies of it in one root, the values of each copy after the first suffixed, the first copy's pcap file's first result adding each other copy's pcap file, so a walk from it covers one tree of 3,760 observables, 12,210 results and 5,729 additions.
- the same tree again, once or ten times, with a YARA result that matched a rule on its deepest file.
- `extra_message_id.email.rfc822`, the largest of the 63 roots with an email result: 75 observables, 246 results, 113 additions.
- `macro_attachment.email.rfc822`, the largest of the 28 roots with a YARA result: 71 observables.

The walks start where they read most: `last_pending_below`, `yara_rules_below` and `observables_below` (of URLs, what `brocess`' logger reads below) from the pcap file down; `last_pending_below` with one queued task, of the module with the most tasks on the root's files, on a file nothing in the tree added, so the answer is no and both walks run to their ends; `carrying_email` from the email root's deepest observable up, and from `many_hosts.pcap`'s deepest observable up, where there is no email; `origins` from the root's three deepest files up. Each walk's SQL, HEAD's and the change's, is prepared and run with `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) EXECUTE`, with `plan_cache_mode` forced to a custom plan and then a generic one, first with the copies unknown to the statistics (stale), then after `ANALYZE` of the four tables (fresh). Each cell is one warm-up run and then five, in each of three databases made the same way: 15 runs. Rows read are `pg_stat_xact_user_tables`' sequential and index fetches around each run. Each cell: rows read; shared buffers; execution ms, median (range). Rows and buffers were the same in every run except where a range is given. *one* and *ten* are on the 474-root base, *one90* and *ten90* on the 90-root one.

The harness is `tools/task-cost/walk-plans/` (`run`, which calls `prepare.py`, `measure.sql` and `table.py`). After the e2e run above, on the dev stack, with v0.7.8-g94 (the tables' HEAD) as the base commit:

```sh
tools/task-cost/walk-plans/run --bases v0.7.8-g94     # build the two bases from the e2e stack, then measure
tools/task-cost/walk-plans/run v0.7.8-g94             # measure again on the bases kept
```

It picks the source roots by query (the largest, the largest with an email result, the largest with a YARA result) and prints the tables below; `BUILDS` (3) and `RUNS` (5) set the counts. The runs here were made with the same SQL from scratch files, before the harness was committed. A check run of the committed harness, one build of one run on copies of the same two bases (`--bases` itself not run, the e2e stack being down by then), gave the same rows read in most cells; where the 90-root base's stale plans differed, it was a copy of that base made again, whose fresh `VACUUM ANALYZE` gave some statements other plans (`takes::origins`' stale generic plan on *ten90* read 4,290 rows instead of 533).

| *one* | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| `last_pending_below`, HEAD | 1,803; 4,700; 1.06 (0.83–1.10) | 1,795; 4,700; 1.00 (0.87–1.21) | 1,803; 4,700; 1.05 (0.98–1.13) | 1,795; 4,700; 1.05 (0.98–1.17) |
| the change | 1,803; 4,700; 1.08 (0.89–1.18) | 1,795; 4,700; 0.94 (0.84–1.12) | 1,803; 4,700; 1.07 (1.04–1.21) | 1,795; 4,700; 1.07 (1.00–1.12) |
| `yara_rules_below`, no YARA result, HEAD | 2; 20; 0.07 (0.06–0.08) | 0; 20; 0.06 (0.05–0.09) | 1,795; 4,712; 1.04 (0.96–1.07) | 0; 20; 0.05 (0.05–0.10) |
| fenced, no check (round 95) | 3,016; 6,810; 1.26 (1.19–1.48) | 3,014; 6,810; 1.24 (1.20–1.58) | 3,016; 6,810; 1.39 (1.20–1.64) | 3,014; 6,810; 1.39 (1.18–1.47) |
| the change | 2; 20; 0.07 (0.06–0.09) | 0; 20; 0.07 (0.06–0.10) | 2; 20; 0.06 (0.05–0.09) | 0; 20; 0.06 (0.05–0.12) |
| `yara_rules_below`, one YARA result, HEAD | 1,797; 4,698; 0.91 (0.85–1.09) | 1,795; 4,698; 0.89 (0.86–1.06) | 1,797; 4,698; 1.02 (0.85–1.05) | 1,795; 4,698; 1.01 (0.81–1.16) |
| the change | 3,019; 6,799; 1.28 (1.20–1.54) | 3,017; 6,799; 1.30 (1.26–1.57) | 3,019; 6,799; 1.46 (1.26–1.55) | 3,017; 6,799; 1.28 (1.23–1.54) |
| `observables_below`, HEAD | 1,851; 4,725; 1.02 (0.83–1.11) | 1,847; 4,700; 1.01 (0.84–1.10) | 1,851; 4,700; 1.03 (0.84–1.10) | 1,847; 4,700; 1.01 (0.79–1.06) |
| the change | 2,172; 5,655; 1.32 (1.09–1.36) | 2,168; 5,655; 1.29 (1.00–1.36) | 2,172; 5,655; 1.28 (1.05–1.35) | 2,168; 5,655; 1.29 (1.04–1.44) |
| `takes::origins`, HEAD | 1,596; 143; 0.26 (0.22–0.31) | 1,588; 143; 0.23 (0.21–0.27) | 82; 64; 0.11 (0.09–0.13) | 1,588; 143; 0.25 (0.21–0.27) |
| the change | 399; 116; 0.15 (0.13–0.23) | 21; 51; 0.11 (0.09–0.13) | 25; 51; 0.11 (0.11–0.23) | 21; 51; 0.10 (0.09–0.23) |

| *ten* | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| `last_pending_below`, HEAD | 17,949; 46,805; 9.34 (8.39–11.06) | 17,941; 46,805; 9.94 (8.46–12.22) | 17,949; 46,805; 10.04 (8.54–10.91) | 17,941; 46,805; 9.93 (8.47–10.50) |
| the change | 17,949; 46,805; 8.59 (8.36–10.78) | 17,941; 46,805; 9.92 (8.44–11.14) | 17,949; 46,805; 10.22 (9.87–10.56) | 17,941; 46,805; 8.55 (8.33–10.77) |
| `yara_rules_below`, no YARA result, HEAD | 2; 146; 0.34 (0.28–0.41) | 17,939; 46,943; 10.12 (8.56–10.97) | 18,023 to 30,151; 46,867 to 67,812; 11.81 (8.84–15.83) | 17,939; 46,943; 10.41 (8.58–10.62) |
| fenced, no check (round 95) | 30,151; 67,812; 15.08 (12.36–16.30) | 30,149; 67,812; 14.25 (12.33–15.60) | 30,151; 67,812; 14.63 (12.47–16.46) | 30,149; 67,812; 12.74 (12.15–15.16) |
| the change | 2; 146; 0.33 (0.28–0.41) | 0; 146; 0.35 (0.28–0.47) | 84; 70; 0.06 (0.05–0.06) | 0; 146; 0.29 (0.27–0.35) |
| `yara_rules_below`, one YARA result, HEAD | 17,943; 46,893; 10.39 (8.77–11.09) | 17,941; 46,893; 8.84 (8.69–11.16) | 18,024 to 30,153; 46,817 to 67,738; 12.21 (8.48–15.57) | 17,941; 46,893; 8.84 (8.61–10.69) |
| the change | 30,154; 67,884; 12.75 (12.42–15.93) | 30,152; 67,884; 14.85 (12.71–16.24) | 30,235; 67,808; 12.63 (12.21–15.60) | 30,152; 67,884; 13.03 (12.66–15.96) |
| `observables_below`, HEAD | 18,483; 47,332; 10.28 (8.68–11.38) | 18,479; 46,848; 8.72 (8.40–9.00) | 21,702; 56,295; 12.28 (10.70–12.55) | 18,479; 47,332; 10.43 (9.27–11.76) |
| the change | 21,702; 56,295; 11.34 (11.00–15.04) | 21,698; 56,295; 11.34 (11.12–12.30) | 21,702; 56,295; 13.52 (12.55–14.62) | 21,698; 56,295; 13.20 (11.44–14.67) |
| `takes::origins`, HEAD | 15,753; 495; 1.11 (1.06–1.37) | 533; 117; 0.14 (0.13–0.17) | 541; 117; 0.15 (0.14–0.21) | 533; 562; 0.17 (0.15–0.20) |
| the change | 25; 58; 0.13 (0.11–0.15) | 21; 58; 0.12 (0.10–0.14) | 25; 58; 0.12 (0.11–0.17) | 21; 58; 0.11 (0.10–0.18) |

| *one90* | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| `last_pending_below`, HEAD | 4,883; 5,809; 13.48 (11.37–14.21) | 1,795; 4,352; 0.91 (0.81–1.16) | 1,811; 4,352; 0.99 (0.83–1.20) | 1,795; 4,352; 0.88 (0.82–1.03) |
| the change | 1,861; 4,415; 1.03 (0.84–1.16) | 1,795; 4,352; 0.99 (0.79–1.05) | 1,811; 4,352; 0.85 (0.81–1.02) | 1,795; 4,352; 0.86 (0.81–0.99) |
| `yara_rules_below`, no YARA result, HEAD | 1,225; 1,035; 0.17 (0.14–0.19) | 1,793; 4,360; 0.95 (0.81–0.99) | 1,818; 4,364; 0.82 (0.78–0.95) | 1,793; 4,360; 0.82 (0.78–0.96) |
| fenced, no check (round 95) | 3,018; 6,119; 1.18 (1.03–1.40) | 3,014; 6,119; 1.32 (1.07–1.50) | 3,018; 6,119; 1.17 (1.10–1.36) | 3,014; 6,119; 1.15 (1.11–1.38) |
| the change | 1,225; 1,035; 0.17 (0.14–0.19) | 0; 17; 0.08 (0.07–0.09) | 25; 21; 0.04 (0.04–0.05) | 0; 17; 0.06 (0.05–0.08) |
| `yara_rules_below`, one YARA result, HEAD | 6,686; 7,750; 13.48 (11.46–18.02) | 1,795; 4,351; 0.97 (0.82–1.01) | 1,819; 4,354; 0.83 (0.78–1.01) | 1,795; 4,351; 0.84 (0.81–0.89) |
| the change | 3,673; 6,629; 1.43 (1.19–1.52) | 3,017; 6,117; 1.19 (1.18–1.24) | 3,041; 6,120; 1.17 (1.11–1.56) | 3,017; 6,117; 1.19 (1.15–1.34) |
| `observables_below`, HEAD | 4,628; 5,996; 13.90 (11.79–14.42) | 2,170; 4,361; 1.00 (0.83–1.06) | 1,855; 4,354; 0.83 (0.78–1.02) | 2,170; 4,361; 1.00 (0.83–1.07) |
| the change | 2,176; 5,345; 1.19 (1.01–1.23) | 2,168; 5,345; 1.05 (1.00–1.27) | 2,176; 5,345; 1.02 (0.97–1.26) | 2,168; 5,345; 1.19 (1.03–1.34) |
| `takes::origins`, HEAD | 1,929; 617; 0.39 (0.34–0.46) | 1,588; 96; 0.23 (0.18–0.26) | 90; 67; 0.12 (0.11–0.17) | 1,588; 96; 0.23 (0.20–0.30) |
| the change | 403; 324; 0.17 (0.15–0.25) | 21; 61; 0.13 (0.11–0.17) | 29; 55; 0.14 (0.11–0.33) | 21; 61; 0.12 (0.11–0.14) |

| *ten90* | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| `last_pending_below`, HEAD | 60,824; 69,993; 1134.71 (1106.26–1168.65) | 17,941; 48,502; 8.96 (8.63–11.11) | 17,957; 48,538; 9.84 (8.43–11.01) | 17,941; 48,502; 9.09 (8.77–10.76) |
| the change | 18,457; 49,108; 9.01 (8.80–11.53) | 17,941; 48,502; 8.60 (8.20–10.89) | 17,957; 48,538; 8.78 (8.50–11.36) | 17,941; 48,502; 8.60 (8.41–10.15) |
| `yara_rules_below`, no YARA result, HEAD | 12,214; 10,223; 1.20 (1.16–1.54) | 17,939; 48,638; 10.32 (8.73–10.92) | 17,964; 48,515; 8.71 (8.38–11.01) | 17,939; 48,638; 8.91 (8.67–10.74) |
| fenced, no check (round 95) | 30,153; 69,922; 14.53 (12.12–16.79) | 30,149; 69,922; 14.32 (12.62–16.74) | 30,153; 69,922; 14.38 (12.05–15.29) | 30,149; 69,922; 14.48 (12.43–15.68) |
| the change | 12,214; 10,223; 1.45 (1.18–1.55) | 0; 144; 0.34 (0.28–0.47) | 25; 21; 0.04 (0.04–0.05) | 0; 144; 0.34 (0.28–0.40) |
| `yara_rules_below`, one YARA result, HEAD | 78,999; 88,427; 1133.20 (1106.35–1169.28) | 17,941; 48,605; 10.39 (8.67–11.33) | 17,965; 48,481; 10.02 (8.41–10.23) | 17,941; 48,605; 10.14 (8.70–11.22) |
| the change | 30,808; 70,381; 13.98 (12.36–15.43) | 30,152; 69,992; 13.28 (12.73–15.74) | 30,176; 69,868; 14.35 (12.62–16.12) | 30,152; 69,992; 13.42 (12.62–16.18) |
| `observables_below`, HEAD | 55,125; 68,750; 1137.25 (1097.15–1205.77) | 21,698; 58,600; 12.30 (9.98–13.57) | 18,487; 48,611; 8.80 (8.51–11.20) | 21,698; 58,600; 10.27 (10.05–12.94) |
| the change | 21,706; 58,600; 12.66 (10.94–14.56) | 21,698; 58,600; 11.36 (10.89–14.24) | 21,706; 58,655; 11.03 (10.85–13.52) | 21,698; 58,600; 11.32 (10.80–13.73) |
| `takes::origins`, HEAD | 38,674; 7,229; 3.81 (3.27–4.10) | 533; 142; 0.16 (0.14–0.19) | 549; 142; 0.17 (0.16–0.20) | 533; 142; 0.16 (0.15–0.19) |
| the change | 3,787; 189; 0.39 (0.33–0.51) | 21; 61; 0.12 (0.10–0.18) | 29; 61; 0.13 (0.12–0.18) | 21; 61; 0.12 (0.11–0.16) |

On the 474-root base no HEAD plan scanned the root by `root_id` alone at each step: a root missing from the 100 most common values is estimated at the mean of the others, not at one row (#37's last comment found the same with 300 roots). On the 90-root base HEAD's stale custom plans did, and their cost grew with the tree: `last_pending_below` 13.5 ms on *one90* and 1,135 ms on *ten90*, `observables_below` 13.9 and 1,137 ms, `yara_rules_below` with a YARA result 13.5 and 1,133 ms. The change's plans for the same cells take 1.0 to 1.4 ms and 9 to 14 ms. `takes::origins` gains on both bases: HEAD read 82 to 38,674 rows a call and took 0.11 to 3.81 ms (medians), the change reads 21 to 3,787 and takes 0.10 to 0.39 ms; its stale custom plan on *ten90* still finds the starting files among the root's observables, the read #37 leaves.

`carrying_email`, which reads the root's email results, was measured in the same runs, on both bases, from the deepest observable of the email root and of `many_hosts.pcap`, which has none; the 474-root base holds 63 roots' email results, the 90-root one fewer. The figures below run over the 16 cells (four scenarios, stale and fresh, custom and generic): rows read, and the range of the cells' median times, 15 runs each. On the email root the change reads 268 to 276 rows against HEAD's 195 to 951, in the same time within the spread (medians 0.85 to 0.93 ms against 0.70 to 1.15). On `many_hosts.pcap` it reads 616 to 624 rows in 0.24 to 0.30 ms (medians), where HEAD's stale custom plans read 28,957 rows on *ten* (1.8 ms) and 28,961 on *ten90* (18.3 ms). The same check `yara_rules_below` now makes, run first on the email type, was tried on it too. It cut the read on a root without email to 0 to 77 rows and 0.04 to 0.35 ms in most cells, but its stale custom plan on the 90-root base read the root's every result to find none (1,229 rows on *one90*, 12,218 and 1.40 ms on *ten90*, against the walk's 0.30), and on the email root it cost the same within the spread. `carrying_email` runs once per lease of a module that reads the email, and its walk up is short, so it was left without the check.

**What the change costs.** The open question was whether, with fresh statistics on a large root, one index probe per row of a walk costs more than HEAD's hash join. For `observables_below` it does. HEAD joined the walk to the root's URLs by a hash join over `observables_one_per_value`, and the change looks each observable of the walk up by `(root_id, id)` and checks its type after: 4,700 against 5,655 buffers on *one* (1.0 against 1.3 ms), 46,848 or 47,332 against 56,295 on *ten* (8.7 to 10.4 ms against 11.3 to 13.5). HEAD's own custom plan with fresh statistics on *ten* chose the probes too (56,295 buffers, 12.3 ms). The walk runs on the lease of a module that runs last and reads below (`brocess`' logger), outside the root's lock, once per such task. It is kept fenced: in exchange for that 19%, a root the statistics don't hold on a database of 100 roots or fewer, a new deployment's or the dev stack's, reads a bounded tree where HEAD's plan read 55,125 rows in 1,137 ms on *ten90*, and uptime ranks above performance (AGENTS.md, *Engineering values*). The trade can be looked at again once #37's statistics migration bounds the estimate for such a root; with it, HEAD's hash join would no longer risk the per-step scan.

`yara_rules_below` as round 95 left it, fenced but without the check, cost more for another reason. Most of HEAD's plans started from the root's results of the YARA type, a `BitmapAnd` of `results_one_per_module` by the root and `results_analysis_type`, and on a root with none they never walked; the fenced walk walked the whole tree first and filtered the type after: 1.2 to 1.4 ms on *one* and 12.7 to 15.1 ms on *ten*, where those HEAD plans took 0.05 to 0.34 ms. Only 28 of the e2e run's 474 roots have a YARA result, so that root is the usual case. The change now starts the walk only when `EXISTS` finds a result of the type in the root. On a root without one it reads 0 to 84 rows in 0.04 to 0.35 ms in 14 of the 16 cells, as fast as HEAD's plans that didn't walk and faster than those that did (0.8 to 11.8 ms). In the other two, the stale custom plans on the 90-root base, it and HEAD both read the root's results once to find none (1,225 rows, 0.17 ms, on *one90*; 12,214 rows, 1.2 to 1.45 ms, on *ten90*). Where the root has a YARA result it walks fenced, 1.2 to 1.5 ms on *one* and 12.6 to 14.9 ms on *ten*, where HEAD took 0.9 to 1.0 and 8.8 to 12.2 on the 474-root base and 1,133 ms under the stale custom plan on *ten90*. That is about 45% more buffers than HEAD's bounded plans (4,698 against 6,799 on *one*, 46,893 against 67,884 on *ten*), more than `observables_below`'s 19%, and it is kept for the same trade: the walk runs on a task's lease, outside the root's lock, and on a database of 100 roots or fewer its worst case is bounded where HEAD's read 78,999 rows in 1,133 ms on *ten90*. As for `observables_below`, #37's statistics migration would let the trade be looked at again. The check's own worst case is that one read of the root's results. On `macro_attachment.email.rfc822`, a real root with three YARA results, the change reads 608 to 617 rows in 0.32 to 0.41 ms against HEAD's 357 to 1,370 in 0.22 to 0.76.

**Time under the lock.** #36's *Done when* asks that the measurement record any change in time under the lock. Of the five walks, only `takes::origins` runs under the root's lock (`takes::held`); the other four run on a task's lease. Its change is the one in the tables: from 0.11 to 3.81 ms a call at HEAD to 0.10 to 0.39 ms on these roots, measured with `EXPLAIN`. No stack run measured the lock: the lock-time spread between runs, about 0.3 ms between medians in *Lookups a task under the root's lock (#30)*, is larger than the change on `many_hosts.pcap`. The *Done when*'s clause is read as that: the change in time of the walk the lock holds.

**What these numbers include.** `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)` counts each node's rows, so the times run somewhat slower than the statements alone; every buffer was already in shared buffers. The databases were idle and held nothing else. The copied roots' rows were all written just before the stale runs and not yet vacuumed, so their heap pages weren't all-visible. The *ten* roots are ten copies of one sample linked under one result, not real roots of that size, and their walks cover every copy; the YARA result on the copies is one row added by hand. The 90-root base is the 474-root one with rows deleted and then vacuumed. How often roots have a YARA or an email result depends on what a site analyzes; in the e2e run it is 28 and 63 of 474. Not measured: other start points of each walk, and the walks' share of a run's time in the stack.

## The wait for a database connection (#31)

Measured 2026-12-02, ace-rs at `3c729bc9`, on the machine and setup of the baseline (ace3's stack up and idle, a site's dev stack in a restart loop), with PostgreSQL 19.0. Nothing in the code changed.

**The short answer.** An end waits for a connection because the core has 5 connections to work with, not 10, and most of those 5 are waiting for a root's row lock. Five of the pool's 10 connections are `LISTEN` connections that the core holds for as long as it runs. While an end waited for a connection, the other 5 were on average 2.4 waiters on the root's lock with the eight samples at once and 3.5 on `many_hosts.pcap`. sqlx's ping before handing out a connection takes 0.065 ms. A pool of 20 or 40 removed the wait for a connection, and the same ends then waited for the root's lock instead. The lock statement's time grew three to six times, an end took longer to handle, Postgres used more CPU, and no run was faster. So the cause is the root's lock, and the fix is #32. The pool's size and its ping stay as they are.

**What holds the core's connections.** `ace serve` has one pool, `Db::connect` with `DbConfig`'s defaults: at most 10 connections, a 10 s acquire timeout, and sqlx's own defaults for the rest (`test_before_acquire` on, no minimum, idle connections closed after 10 minutes). `sqlx::postgres::PgListener::connect_with(pool)` takes a connection from the pool and keeps it until the listener is dropped. Five such listeners run for the life of `ace serve`:

- the lease API's listener on `ace_rs_tasks` (`Api::new`);
- the hooks worker's and the QA recorder's `Wakeups` on `ace_rs_tasks` (`hooks::run_worker`, `yara_qa::run_recorder`);
- the routing and search workers' `Completions` on `ace_rs_root_complete` (`routing::run_worker`, `search::run_worker`).

A sixth is taken while anyone has an alert's page open (`alert_view`'s listener on `ace_rs_results`, through `Gate::listener`, whose comment calls it "a connection of its own"). On an idle stack `pg_stat_activity` showed the core with 8 connections: these 5 `LISTEN`s and 3 idle in the pool. Every other holder (the end, the lease, the reaper, the scheduler, the workers' claims, the GUI's and the JSON API's requests) takes a connection for a transaction or a statement and gives it back. The pools hold no database credentials. The stack's Postgres allows 100 connections (`max_connections`, the image's default). Besides the core's, `ace compare` has a pool of its own (at most 10), `ace serve-ai` held 2, and a few came from the harness's `psql`.

**What was added for this.** `pool-instrumentation.patch`, on top of `instrumentation.patch`:

- It takes a transaction's connection apart from its `BEGIN`. Each transaction's start stamps the pool's open and idle connections, and how many of the core's transactions were already waiting for a connection (`p_size`, `p_idle`, `p_waiting`). Then it stamps `acquired` between the pool's acquire and `BEGIN`, and `pinged` from a `before_acquire` hook, which runs after the ping on a connection the pool had idle.
- The core logs its pool's size, idle count and waiting transactions every 5 ms (`taskcost pool`). The waiting count covers `Db::transaction` and `Db::begin`, not a statement run straight on the pool.
- `ACE_RS_TASKCOST_POOL_MAX` and `ACE_RS_TASKCOST_TEST_BEFORE_ACQUIRE=0` override the pool's size and turn the ping off. A copy of compose.yaml (`compose.taskcost.yaml`, at the checkout's root, used through `ACE_RS_E2E_COMPOSE` and removed after) passes them to the `ace` service. `measure` gives `ace compare` empty values, so only the core's pool changes. One build served every set below.

`measure --backends` samples every client backend every 5 ms, idle ones too, with its address, state, wait and last statement. A sample's rows share one `statement_timestamp()`; the collections below were taken when each row carried its own `clock_timestamp()`, so `measure` ends a sample there where the stamps jump by more than 1 ms or a backend comes again. The core's backends are told from `ace compare`'s, which carry the same name, by their address: the one whose backends `LISTEN`.

`measure --analyze` prints every figure below. Its `end: ...` rows split each end's connection into `waiting for a connection` (the transaction's start to `acquired`, the ping included) and `BEGIN` (`acquired` to `begun`), with the first transaction's open and idle connections and the transactions waiting ahead of it; `first connection, one idle and none waiting` is that wait when there was nothing to wait for, the ping and the hand-over alone. Its section *the core's pool (#31)* gives, for each run, every end of the core (whatever its task's runs): the waits summed, their shares, the pool's log, and with `--backends` the table of what the core's connections were doing. It reads the ends of the run's own tasks (its `tasks.tsv`), since a run's logs start 5 s early and hold the previous run's last ends, and its window is from the first of those ends entered to the last answered. A `--backends` sample counts as "while one waited" when the pool's log line just before it or just after it, each within 5 ms, had a transaction of the core waiting for a connection.

```sh
git apply tools/task-cost/instrumentation.patch tools/task-cost/pool-instrumentation.patch
make prebuilt
git apply -R tools/task-cost/pool-instrumentation.patch tools/task-cost/instrumentation.patch
# compose.taskcost.yaml: compose.yaml with two lines added to the ace service's environment:
#   ACE_RS_TASKCOST_POOL_MAX: ${ACE_RS_TASKCOST_POOL_MAX:-}
#   ACE_RS_TASKCOST_TEST_BEFORE_ACQUIRE: ${ACE_RS_TASKCOST_TEST_BEFORE_ACQUIRE:-}
export ACE_RS_E2E_COMPOSE=compose.taskcost.yaml
collect31() {   # $1 the set's name; the environment holds its override
  docker compose -p ace-rs-e2e -f compose.taskcost.yaml --profile e2e down -v
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label i31-$1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label i31-$1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
}
collect31 head-a; ACE_RS_TASKCOST_POOL_MAX=20 collect31 p20; collect31 head-b; ACE_RS_TASKCOST_POOL_MAX=40 collect31 p40
collect31 head-c; ACE_RS_TASKCOST_TEST_BEFORE_ACQUIRE=0 collect31 noping; collect31 head-d
# head-a, p20 and p40 also ran each collection again with --backends, as i31-NAME-j8-backends and -big-backends
```

Seven fresh stacks, in the order HEAD, 20, HEAD, 40, HEAD, ping off, HEAD, each with a warm-up run and three kept runs per collection at `--slots 8` (8 parser and 8 sandbox slots, 16 lookups, 4 scanners). Every kept run had every sample and every task done: 1,103 to 1,129 tasks with the eight samples at once, 1,689 on `many_hosts.pcap`.

**The pool at HEAD.** Over the four HEAD sets (12 kept runs for each root), every end found all 10 connections open. At an end's first `BEGIN`, none was idle in 76 to 80% of the ends with the eight samples and 95 to 96% on `many_hosts.pcap`. The median end had 1 transaction ahead of it waiting for a connection with the eight samples, 2 on `many_hosts.pcap`, and up to 15. The wait from asking for a connection to having one averaged 2.2 to 2.9 ms an end with the eight samples and 4.8 to 6.8 ms on `many_hosts.pcap`, by run. An acquire that found an idle connection and no transaction waiting took 0.062 to 0.074 ms at the median, the ping and the hand-over together. `BEGIN` took 0.06 ms. Every acquire of a transaction ran the ping.

**What the core's connections were doing**, from the `--backends` samples of `head-a`. Each figure is the mean number of the core's 10 connections in that state, over every sample of a run, then over the samples where a transaction of the core was waiting for a connection (the 5 ms pool log within 5 ms of the sample said so). Ranges are over the three runs:

| | Eight at once: every sample | while one waited (399 to 498 a run) | `many_hosts.pcap`: every sample | while one waited (1,086 to 1,117) |
|---|---|---|---|---|
| A listener, `LISTEN` | 5.00 | 4.99 to 5.00 | 5.00 | 5.00 |
| Waiting for the root's row (`tuple`) | 0.36 to 0.38 | 1.44 to 1.57 | 1.92 to 1.93 | 2.51 to 2.56 |
| Waiting for the root's holder (`transactionid`) | 0.26 to 0.27 | 0.92 to 0.96 | 0.77 | 0.98 to 0.99 |
| Executing a statement | 0.20 to 0.26 | 0.56 to 0.79 | 0.47 to 0.48 | 0.56 to 0.58 |
| Idle in a transaction | 0.20 to 0.27 | 0.68 to 0.91 | 0.32 to 0.36 | 0.39 to 0.44 |
| Reading the core's statement, or flushing WAL | 0.08 to 0.10 | 0.24 to 0.29 | 0.11 to 0.14 | 0.13 to 0.16 |
| Idle outside a transaction | 3.75 to 3.85 | 0.77 to 0.87 | 1.36 to 1.37 | 0.31 to 0.36 |

"Idle outside a transaction" is a connection in the pool, or one the core holds between a statement and the next without a transaction; Postgres can't tell them apart. While one waited, 0.3 to 0.9 of a connection was in that state: the moment a connection is handed over, pinged and sent `BEGIN`. So of the 5 connections left to work with, 2.4 were waiting for a root's lock with the eight samples and 3.5 on `many_hosts.pcap`, and about 1.5 held the lock or ran a transaction. The sampler loads Postgres, as #27's did: with the eight samples Postgres used 5.3 to 6.3 CPU-seconds a run under it against 3.6 to 3.7 without. So these counts describe the sampled runs.

**The levers.** Per run of each set, the waits summed over a run's ends in seconds; in brackets each run's sum over the run's ends' handling summed, as a range over the runs; and the run itself:

| Eight samples at once | HEAD (four sets) | Pool of 20 | Pool of 40 | Ping off |
|---|---|---|---|---|
| Waiting for a connection, mean ms an end | 2.23 to 2.86 | 0.65 to 0.84 | 0.13 to 0.14 | 2.38 to 2.42 |
| Waiting for a connection, s a run (share of the ends' handling) | 2.5 to 3.2 (20 to 22%) | 0.7 to 1.0 (3 to 4%) | 0.1 to 0.2 (0 to 1%) | 2.7 (19 to 20%) |
| The root's lock statement, s a run (share) | 4.6 to 6.0 (36 to 39%) | 15.5 to 17.3 (72 to 73%) | 22.3 to 30.2 (81 to 83%) | 5.2 to 5.8 (39 to 41%) |
| The ends' handling, s a run | 12.7 to 15.6 | 21.5 to 23.6 | 27.6 to 36.4 | 13.5 to 14.1 |
| `ace compare`'s seconds, each run | 11.4, 10.4, 9.9; 9.9, 11.4, 11.4; 12.6, 10.1, 11.6; 10.4, 10.4, 10.4 | 12.4, 10.6, 11.6 | 11.4, 10.1, 10.3 | 10.6, 10.4, 11.1 |
| Postgres CPU-seconds | 3.4 to 3.9 | 3.9, 3.9, 3.9 | **4.6, 4.6, 4.1** | 3.6, 3.4, 3.4 |
| Core CPU-seconds | 2.2 to 2.5 | 2.3 to 2.4 | 2.4 to 2.6 | 2.1 to 2.2 |
| Parser declined (690): the end handled, median (range of the runs' medians) | 3.71 to 4.26 by set (3.34 to 4.61), mean 6.47 to 6.66 | 3.73 (3.44 to 4.02), mean 11.24 | 3.63 (3.33 to 3.97), mean 15.72 | **4.82 (4.32 to 5.00)**, mean 6.78 |
| Lookup (1,809): the end handled | 11.76 to 12.64 (11.28 to 14.11) | **20.73 (19.96 to 21.10)** | **23.80 (22.02 to 25.52)** | 12.62 (11.71 to 13.47) |
| Lookup: its claim to the end answered | 32.79 to 35.06 (30.22 to 37.87) | 31.14 (30.77 to 32.99) | 32.67 (30.32 to 35.08) | 32.73 (30.32 to 34.12) |

| `many_hosts.pcap` | HEAD (four sets) | Pool of 20 | Pool of 40 | Ping off |
|---|---|---|---|---|
| Waiting for a connection, mean ms an end | 4.78 to 6.83 | 2.23 to 2.39 | 0.07 to 0.08 | 5.05 to 5.42 |
| Waiting for a connection, s a run (share) | 8.3 to 11.9 (23 to 26%) | 3.9 to 4.2 (4 to 5%) | 0.1 (0%) | 8.8 to 9.4 (24 to 25%) |
| The root's lock statement, s a run (share) | 16.0 to 21.5 (44 to 47%) | 65.2 to 78.1 (84 to 85%) | 106.7 to 111.9 (94%) | 16.9 to 17.0 (45 to 46%) |
| The ends' handling, s a run | 35.6 to 47.8 | 78.1 to 91.9 | 113.3 to 118.8 | 37.1 to 37.6 |
| `ace compare`'s seconds, each run | 7.3, 7.3, 8.6; 7.1, 7.6, 7.3; 7.1, 7.3, 7.1; 7.3, 6.8, 7.1 | 7.6, 9.4, 7.6 | 8.9, 8.1, 8.6 | 7.1, 7.1, 7.1 |
| Postgres CPU-seconds | 4.8 to 6.0 | 5.9, 6.8, 6.1 | **7.3, 6.9, 7.1** | 4.8, 4.7, 4.8 |
| Core CPU-seconds | 2.8 to 3.4 | 3.1 to 3.6 | 3.3 to 3.5 | 2.6, 2.6, 2.6 |
| Parser declined (774): the end handled | 13.83 to 15.09 (12.95 to 17.22) | **35.92 (35.20 to 36.70)** | **57.83 (55.01 to 59.95)** | 14.57 (14.17 to 15.05) |
| Lookup (3,189): the end handled | 17.82 to 19.46 (16.67 to 22.10) | **42.79 (41.61 to 44.53)** | **65.82 (63.46 to 67.93)** | 18.30 (18.05 to 18.43) |
| Lookup: its claim to the end answered | 48.43 to 53.13 (46.50 to 59.06) | 57.99 (56.36 to 61.81) | **68.03 (65.75 to 70.21)** | 47.50 (47.23 to 47.76) |

In bold, the figures outside every HEAD set's range: for a median, the median and its runs' range lie above every HEAD set's median; for CPU, every run lies above HEAD's runs. The four HEAD sets agree with each other, so the stacks didn't drift over the session.

- **A pool of 20 or 40.** The wait for a connection fell to 0.7 to 0.9 ms an end with 20 and to 0.07 to 0.14 ms with 40, where no end found the pool empty. The wait for the root's lock grew by more than that: per run, 2 s less waiting for connections bought 11 s more waiting for the lock with the eight samples at 20, and 6 s less bought 50 s more on `many_hosts.pcap`. The `--backends` samples show where the ends went. While one waited for a connection, 8.0 to 8.9 of the core's connections waited on the root's row with the eight samples at 20 (1.4 to 1.6 at HEAD), and 12.2 to 12.3 on `many_hosts.pcap` (2.5). The lease's claim and decision got faster too, since they took connections from the same pool: a lookup's claim statement on `many_hosts.pcap` averaged 0.99 ms at 40 against 3.26 to 3.44 over the four HEAD sets. So more tasks ran and reached their end at once, and the ends queued on the root's lock instead of the pool. The lock lets one end through at a time, so no run finished sooner: no wall time moved beyond the spread at 20, and at 40 `many_hosts.pcap` took 8.1 to 8.9 s against 6.8 to 8.6 at HEAD. A longer queue on the lock cost Postgres CPU. With the eight samples it used 3.9 CPU-seconds a run at 20 and 4.1 to 4.6 at 40, against 3.4 to 3.9 at HEAD. On `many_hosts.pcap` it used 6.9 to 7.3 at 40, against 4.8 to 6.0. A lookup's claim to its end answered, the latency a task sees, didn't fall at 20 or 40, and on `many_hosts.pcap` it rose at 40.
- **The ping off.** An acquire that found an idle connection fell from 0.065 to 0.003 ms at the median. The wait for a connection, the lock statement, the run's time and its CPU didn't move beyond the spread. One figure did: a declined parser task's end with the eight samples, 4.82 ms at the median (4.32 to 5.00) against 3.71 to 4.26 by HEAD set. It is likely noise. Taking the ping out can't add 0.6 ms to an end, the waits that make up an end (the connection, the lock) didn't move, the mean (6.78) is within HEAD's 6.47 to 6.66 by 0.1 ms, and the same class on `many_hosts.pcap` lies within HEAD's range. The ping is a round trip that finds a connection the server has dropped (after a Postgres restart, say) before a transaction uses it. For 0.06 ms an acquire it stays.
- **The connections in Postgres.** The peak of client backends seen in the `--backends` samples was 11 to 15 at HEAD, 21 to 27 with the core's pool at 20, and 40 to 43 at 40, against `max_connections` of 100. Each backend costs Postgres a process and a few MB.

**Recommendation.** Change neither the pool's size nor its ping for #31. The wait for a connection is the root lock's queue, and the pool is where the queue happens to form. A bigger pool moves the queue onto the lock, where each waiter holds a backend and costs Postgres CPU, and the ends and the runs got no faster. The fix is #32: hold the root's lock for less time, or take it less often. Once #32 is in, rerun this section's HEAD collections: the wait for a connection should fall with the lock's queue, and if it doesn't, the pool's size is worth trying again.

The listeners are a separate risk to uptime, and the measurement found it; it is #41. Each listener a change adds takes one of the pool's 10 for good, and nothing says so. By the code, open alert pages already make it 6: they share one listener a process, so it is 6 however many are open. That wasn't measured. At 10 the core would have no connection left for any transaction, and every acquire would fail after its 10 s timeout. Two ways out, for #41:

- give each listener a connection outside the pool, as `PgListener::connect` does with a pool of one;
- have one listener per channel in the process, as the lease API's already broadcasts `ace_rs_tasks` to the leases waiting, and let the hooks worker, the QA recorder, routing and search subscribe to it.

Either one lets the core's transactions use all 10 connections, which is twice what they have now. By the table above, that would move some of the wait from the pool to the lock, as a pool of 15 would; 15 wasn't measured. The second way also means 3 fewer backends in Postgres. So it should come with #32, or with the pool lowered to what the transactions have now. *Verify* either way on this harness: the core's `LISTEN` backends sit outside the pool's `size`, the lock statement's share doesn't rise, and `pg_stat_activity` shows the core's connection count you expect.

**What these numbers include.** The instrumented build, with `pool-instrumentation.patch`'s stamps and its 5 ms log in every set, HEAD's too. The waiting count is the core's transactions only: an acquire for a statement run straight on the pool (the lease API's checks, the workers' claims) waits for a connection too but isn't counted, and isn't stamped. The `--backends` samples run a query every 5 ms, which slows a run, so the levers are judged on the runs without them. `pg_stat_statements` was loaded for every collection. Each stack's database held its collections' roots on top of each other, starting empty. Not measured: a pool of 15, which is what the core's transactions would have with the listeners outside the pool; 4 slots; the GUI's connections under use; and production-sized roots, where the lock's queue is longer.

## The listeners taken out of the pool (#41)

Measured 2026-12-02, ace-rs at `c71397cf` (HEAD) against the same commit with #41's change, in two rounds, on the machine and setup of the baseline (ace3's stack up and idle, a site's dev stack up), with PostgreSQL 19.0.

**The short answer.** The core's listeners now share one connection outside the pool, so its transactions have all 10 of the pool's connections instead of 5. The wait for a connection fell by half, and as #31 predicted, the wait moved onto the root's lock. The lock statement's share of the ends' handling rose from 36 to 40% to 59 to 62% with the eight samples at once, and from 43 to 46% to 70 to 71% on `many_hosts.pcap`. The ends' handling took about half as long again. No run was faster or slower beyond the spread, and Postgres used at most 0.5 CPU-seconds a run more. A declined parser task on `many_hosts.pcap` waited 7 to 8 ms longer from its claim to its end answered, and a lookup there 2.5 ms longer. So the change is for uptime and gives no speed. The speed is still in #32. A second round measured the core's pool at 5 and 6 with the change: at 5 every figure lies within HEAD's, and at 6 the lock's share and a declined parser task's end already rise. **`ace serve`'s pool is 5** (`CORE_POOL` in `crates/ace-app/src/serve.rs`), what its transactions had at HEAD, until #32 shortens the lock; then run these collections again and revisit it.

**What changed.** `ace_core::notify` gives each `Db` one listener connection, opened in a pool of one by its first subscription and kept for the `Db`'s life. A task reads it and hands each notification to the channel's subscribers through a `broadcast` channel. The lease API, `Wakeups` (the hooks worker, the QA recorder), `Completions` (routing, search), `CancelWatch` and the alert view's feed each subscribe to it. A subscription takes no connection. `ace serve` builds one `Db`, so it has one listener connection where it had 5 pooled ones, or 6 with an alert page open, and its pool is now 5 connections, which its transactions and the lease API's claims share. `ace serve-ai`, the hunter, `ace compare` and the collectors subscribe to nothing and open none. The stack's Postgres therefore sees at most 6 connections from `ace serve` (5 pooled and 1 listener, against 10 at HEAD), 10 from `ace serve-ai`, 10 from the hunter and 10 from `ace compare`, against `max_connections` of 100. A test's `TestDb` pool of 8 gains at most 1 listener connection, and only in tests that subscribe.

When the connection is lost, the task logs it at WARN and reconnects at once. A failed attempt is logged at ERROR, with the host and port, and retried after 1 s, doubling up to 30 s. The pool of one gets 10 s to open a connection and 5 s more for its `LISTEN`s. When it only timed out, which is all sqlx's pool says of a refused connection, a full server or one starting up, one direct connection of at most 10 s says which, and the ERROR carries that. Each `LISTEN` is bounded at 5 s, and a subscription waits at most 20 s for the task, so one made while an attempt hangs on a server that never answers fails and its caller falls back. A connection that has heard nothing for 30 s is checked with a no-op `LISTEN`, which finds a connection that died without a word, and keeps it reading as a listener in `pg_stat_activity` (this harness tells the core's backends by that). The 30 s run from the last thing heard, a `LISTEN` or a check, whatever requests come in between. Notifications sent while the connection was down are lost, so after a reconnect every subscriber gets `Notice::Missed` and checks again, as it does at its fallback timeout. A subscriber that falls more than 1,024 notices behind gets one too. `Wakeups` treats it as a wakeup, as `try_recv`'s `None` was. `Completions::next` returns `None`, so routing and search look in `queue.root_completions` at once, where before they waited out their poll. The lease API wakes every waiting lease, as its `*` did. The alert view wakes every watch; its feed subscribes with the first watch and runs from then on, since the channel stays listened to anyway. `CancelWatch` ignores it, since the next renewal delivers a cancel.

**How it was measured.** `tools/task-cost/measure` with `instrumentation.patch` and `pool-instrumentation.patch`. The pool patch no longer applied to the change's `db.rs`, so it was adapted to it. The adapted version is the one in `tools/task-cost/` now. Three fresh stacks, in the order HEAD, the change, HEAD. Each had a warm-up run and three kept runs of the eight samples at once (`--slots 8 --jobs 8`) and of `many_hosts.pcap` (`--slots 8`), both with `--statements`. Every kept run had every sample and every task done: 1,115 to 1,127 tasks with the eight samples, 1,689 on `many_hosts.pcap`. A `psql` in the postgres container counted the client backends by application name and address every 0.25 s through each set. The core's address is the one whose backends `LISTEN`.

```sh
# HEAD (the change stashed) and the change, each with both patches; the change's pool patch adapted
git apply tools/task-cost/instrumentation.patch tools/task-cost/pool-instrumentation.patch
make prebuilt; cp -a target/prebuilt target/prebuilt-i41-head      # and -change from the change's tree
git apply -R tools/task-cost/pool-instrumentation.patch tools/task-cost/instrumentation.patch
collect() {   # $1 the set, $2 the build
  docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
  rm -rf target/prebuilt && cp -a target/prebuilt-i41-$2 target/prebuilt
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label i41-$1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label i41-$1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
}
collect head-a head; collect change change; collect head-b head
```

**The figures, with the pool at 10.** From `measure --analyze`'s section *the core's pool (#31)* and its per-class tables. The ranges are over the runs, and HEAD's cover both of its sets (6 runs):

| Eight samples at once | HEAD (two sets) | The change |
|---|---|---|
| The core's backends in `pg_stat_activity`, median of the samples | 10: 5 `LISTEN`, 5 pooled | 11: 1 `LISTEN`, 10 pooled |
| Client backends of the whole stack, peak | 16, 16 | 18 |
| At an end's first transaction, no connection idle | 76 to 79% | 63% |
| Waiting for a connection, mean ms an end | 2.23 to 2.77 | 1.51 to 1.72 |
| Waiting for a connection, s a run (share of the ends' handling) | 2.5 to 3.1 (20 to 22%) | 1.7 to 1.9 (8 to 9%) |
| The root's lock statement, s a run (share) | 4.9 to 5.7 (36 to 40%) | **11.6 to 13.7 (59 to 62%)** |
| The ends' handling, s a run | 12.8 to 14.6 | **18.9 to 23.2** |
| `ace compare`'s seconds, each run | 11.1, 11.1, 11.6; 11.4, 10.6, 9.8 | 10.4, 11.1, 11.9 |
| Postgres CPU-seconds | 3.3 to 3.7 | 3.7 to 4.2 |
| Core CPU-seconds | 2.3 to 2.5 | 2.3 to 2.6 |
| Lookup (1,809): the end handled, median (range of the runs' medians) | 12.74 (11.96 to 13.59); 12.30 (11.36 to 13.22) | **19.46 (18.41 to 21.47)** |
| Lookup: its claim to the end answered | 34.07 (32.52 to 36.63); 34.51 (32.30 to 37.10) | 33.85 (32.06 to 36.52) |
| Parser declined (690): the end handled | 3.74 (3.41 to 3.78), mean 6.88; 3.82 (3.23 to 4.80), mean 6.40 | 4.10 (3.16 to 4.73), mean 9.40 |
| Parser declined: its claim to the end answered | 26.54 (25.80 to 27.73); 26.00 (24.94 to 26.86) | 28.18 (26.39 to 30.66) |

| `many_hosts.pcap` | HEAD (two sets) | The change |
|---|---|---|
| The core's backends, median of the samples | 10: 5 `LISTEN`, 5 pooled | 11: 1 `LISTEN`, 10 pooled |
| Client backends of the whole stack, peak | 11, 11 | 13 |
| At an end's first transaction, no connection idle | 95 to 96% | 90 to 91% |
| Waiting for a connection, mean ms an end | 5.11 to 5.86 | 3.65 to 4.28 |
| Waiting for a connection, s a run (share) | 8.9 to 10.2 (23 to 26%) | 6.4 to 7.4 (11 to 12%) |
| The root's lock statement, s a run (share) | 16.7 to 18.5 (43 to 46%) | **41.5 to 42.5 (70 to 71%)** |
| The ends' handling, s a run | 37.2 to 40.2 | **58.3 to 60.8** |
| `ace compare`'s seconds, each run | 7.1, 7.6, 7.1; 7.3, 7.3, 7.8 | 7.6, 7.3, 7.4 |
| Postgres CPU-seconds | 5.0 to 5.4 | 5.4 to 5.5 |
| Core CPU-seconds | 2.9 to 3.1 | 2.9 to 3.0 |
| Lookup (3,189): the end handled | 18.06 (17.75 to 18.48); 18.54 (18.15 to 18.84) | **31.15 (30.51 to 31.88)** |
| Lookup: its claim to the end answered | 49.25 (48.34 to 49.87); 49.37 (48.16 to 50.99) | **51.94 (51.28 to 52.81)** |
| Parser declined (774): the end handled | 14.42 (14.04 to 14.83); 14.73 (14.37 to 15.08) | **25.87 (25.19 to 26.27)** |
| Parser declined: its claim to the end answered | 33.06 (31.88 to 34.51); 34.33 (33.30 to 35.50) | **41.55 (41.12 to 42.27)** |

In bold, the figures outside both HEAD sets' ranges. The two HEAD sets agree with each other and with #31's four, so the stacks didn't drift.

- **Where the wait went.** With the eight samples, each run spent about 1 s less waiting for a connection and 7 s more on the root's lock. On `many_hosts.pcap` it was 2.5 s less and 24 s more. The lock lets one end through at a time, so more ends inside their transactions means a longer queue on the lock, with each waiter holding a backend. #31's pool of 20 did the same with 15 connections for the transactions, and 10 sits between that and HEAD's 5.
- **What a task sees.** With the eight samples, a lookup's and a declined parser task's time from claim to end answered didn't move beyond the spread. On `many_hosts.pcap` both rose: the lookup by 2.5 ms at the median, the declined parser task by 7 to 8 ms. Its end now waits 19.6 ms for the root's lock at the median, against 6.4 to 6.6. The lookups' claim statement got a little faster, 1.76 ms against 2.04 to 2.11 on `many_hosts.pcap`, since the lease's claim takes its connection from the same pool. No run's wall time moved.
- **`run_seconds` fell**, from a median of 22.6 to 25.4 ms a task to 16.7 to 19.0 with the eight samples. That is not a speed-up. `run_seconds` stops when the end's transaction starts, and the transaction now starts sooner and then waits on the lock inside it.
- **Postgres's connections.** The core holds one more backend than before (11 against 10), all of its pooled ones busy under load. The whole stack's peak, `ace compare`'s pool included, was 13 to 18 against 11 to 16.

**The pool at 5 and 6.** Owner's request after the first round: ship the change with the core's pool at what its transactions had at HEAD, so a task's end keeps HEAD's latency until #32. Four more fresh stacks, in the order HEAD, the change with the pool at 5, the change at 6, HEAD, each with a warm-up and three kept runs of both collections as above. One build of each: the pool's size came from `pool-instrumentation.patch`'s `ACE_RS_TASKCOST_POOL_MAX`, passed to the `ace` service alone through `compose.taskcost.yaml` as in #31 (`ACE_RS_E2E_COMPOSE`), and `printenv` in the core's container showed 5 and 6, and nothing for HEAD. Every kept run had every sample and every task done, and no run logged an ERROR or a pool timeout in the core. HEAD's columns are both of its sets (6 runs):

| Eight samples at once | HEAD | Pool of 5 | Pool of 6 |
|---|---|---|---|
| The core's backends, median of the samples | 10: 5 `LISTEN`, 5 pooled | 6: 1 `LISTEN`, 5 pooled | 7: 1, 6 |
| Waiting for a connection, mean ms an end | 2.27 to 2.72 | 2.27 to 2.51 | 1.99 to 2.79 |
| Waiting for a connection, s a run (share) | 2.6 to 3.1 (20 to 22%) | 2.6 to 2.8 (20%) | 2.2 to 3.1 (16 to 18%) |
| The root's lock statement, s a run (share) | 4.8 to 5.6 (37 to 40%) | 5.0 to 5.4 (38 to 39%) | **6.0 to 8.6 (43 to 45%)** |
| The ends' handling, s a run | 12.7 to 14.6 | 13.0 to 14.1 | 13.4 to **19.1** |
| `ace compare`'s seconds, each run | 10.4, 10.3, 10.4; 10.6, 11.4, 9.6 | 9.8, 10.3, 10.4 | 11.9, 11.1, 11.4 |
| Postgres CPU-seconds | 3.4 to 3.9 | 3.4 to 3.6 | 3.5 to 4.1 |
| Lookup: the claim statement, median | 1.415; 1.351 | 1.319 | 1.361 |
| Lookup: its claim to the end answered | 33.06 (31.68 to 35.40); 32.55 (29.67 to 36.72) | 33.09 (31.93 to 35.06) | 33.52 (30.71 to 38.73) |
| Parser declined: its claim to the end answered | 27.10 (25.99 to 28.67); 26.31 (24.92 to 29.45) | 25.67 (24.18 to 27.08) | 27.56 (26.58 to 28.90) |
| Parser with a result: its claim to the end answered | 38.65 (38.56 to 39.71); 37.07 (32.69 to 44.78) | 37.41 (32.57 to 39.87) | 38.05 (34.93 to 40.82) |

| `many_hosts.pcap` | HEAD | Pool of 5 | Pool of 6 |
|---|---|---|---|
| Waiting for a connection, mean ms an end | 5.16 to 5.43 | 5.19 to 5.29 | 4.87 to 5.03 |
| Waiting for a connection, s a run (share) | 9.0 to 9.5 (23 to 25%) | 9.0 to 9.2 (24 to 26%) | 8.5 to 8.7 (21%) |
| The root's lock statement, s a run (share) | 16.6 to 18.1 (44 to 45%) | 16.3 to 16.7 (44 to 45%) | **21.4 (52 to 53%)** |
| The ends' handling, s a run | 37.2 to 40.2 | 36.0 to 37.7 | **40.3 to 41.1** |
| `ace compare`'s seconds, each run | 7.1, 7.1, 8.1; 7.1, 7.1, 7.1 | 7.1, 7.1, 7.1 | 7.1, 7.1, 7.1 |
| Postgres CPU-seconds | 5.0 to 5.4 | 4.9 to 5.0 | 5.0 |
| Lookup: the claim statement, median | 2.053; 2.106 | 1.999 | 2.058 |
| Lookup: the end handled | 18.49 (17.76 to 19.15); 17.95 (17.77 to 18.10) | 17.87 (17.40 to 18.25) | **20.37 (20.01 to 20.73)** |
| Lookup: its claim to the end answered | 49.38 (47.31 to 51.78); 48.78 (47.70 to 49.31) | 48.35 (46.91 to 49.49) | 48.73 (48.00 to 49.85) |
| Parser declined: the end handled | 14.80 (14.15 to 15.30); 14.35 (13.75 to 14.63) | 14.67 (14.22 to 15.91) | **17.14 (16.16 to 17.96)** |
| Parser declined: its claim to the end answered | 34.23 (34.01 to 34.43); 33.03 (32.19 to 33.32) | 33.83 (32.83 to 34.97) | **35.42 (34.94 to 36.67)** |
| Parser with a result: its claim to the end answered | 56.50 (55.63 to 57.22); 56.51 (55.57 to 58.24) | 55.97 (53.16 to 57.91) | 57.53 (55.69 to 59.25) |

In bold, the figures outside both HEAD sets' ranges. These two HEAD sets agree with the first round's.

- **At 5,** every figure lies within HEAD's: the wait for a connection, the lock's share, the ends' handling, each class's claim to its end answered, the run's time and Postgres's CPU. That is what to expect: the transactions have the same 5 connections as at HEAD, and the listeners were never doing a transaction's work.
- **At 6,** one more end at a time gets into its transaction and waits on the lock there. On `many_hosts.pcap` the lock's share rises to 52 to 53%, a lookup's and a declined parser task's ends take 2 to 3 ms longer, and the declined task's claim to its end answered is 1 to 2 ms longer than HEAD's. With the eight samples, the lock's share rises to 43 to 45%.
- **The lease's claims share the pool, and 5 doesn't starve them.** A lookup's claim statement took 1.32 ms at the median with the eight samples and 2.00 on `many_hosts.pcap` at 5, against 1.35 to 1.42 and 2.05 to 2.11 at HEAD. The claims had the same 5 connections at HEAD.
- **Postgres's connections.** The core holds 6 backends at the median at 5 (1 `LISTEN`, 5 pooled), against 10 at HEAD. The whole stack's peak was 7 to 12 against 12 to 16.

**Recommendation.** Ship the change with the pool at 5 (`CORE_POOL` in `crates/ace-app/src/serve.rs`). Listening no longer takes a connection from the transactions, so adding a listener can't starve the pool, and a task's end keeps HEAD's latency. `ace serve-ai`, the hunter and the other commands keep `DbConfig`'s default of 10, as they listen to nothing. For the speed, #31's conclusion holds: the root's lock is the queue, and #32 is the fix. Once #32 is in, run these collections again at 5 and at 10, and raise the pool if the lock's share falls.

**What these numbers include.** The instrumented builds, with `pool-instrumentation.patch`'s 5 ms pool log in both. One set of each variant of the change against two of HEAD in each round; the second round's pool sizes came from the patch's override, not from `CORE_POOL`, which reads the same way in `Db::connect`. The connection sampler, a query every 0.25 s, ran in every set. `pg_stat_statements` was loaded for every collection. Each stack's database held its collections' roots on top of each other, starting empty. Not measured: 4 slots, the GUI under use, a reconnect under load, and production-sized roots.

## The statements an end sends under the root's lock (#32)

Measured 2026-12-03, ace-rs at `7653c709` (HEAD) and that commit with #32's first two steps, on the machine and setup of the baseline (ace3's stack up and idle, a site's dev stack in a restart loop), with PostgreSQL 19.0 and the core's pool at 5 (`CORE_POOL`).

**The short answer.** A task's end holds its root's lock across one round trip a statement, and a lookup's landing sent 25 statements under it, a declined end 4. Each costs the hold about 0.09 ms beyond its execution: the round trip and the core's turn. Almost every one reads what eligibility, the pre rules and the declarations decide on, which another end of the same root changes, so it can't move before the lock; nothing under the lock can move after the commit. What can go is the statements that are redundant or provably change nothing. The change removes those (steps 1 and 2 below): the statements under the lock fell by 31% with the eight samples and 34% on `many_hosts.pcap` (a lookup's landing 25 to 16, a declined end 4 to 2), the hold by about a quarter, and the wait for the lock by 14 to 29% a run on the eight samples and 21 to 35% on `many_hosts.pcap`, about as much as the hold, within the spread. A lookup's claim to its end answered fell by 5 to 6 ms and 10 to 14 ms. On `many_hosts.pcap` the run's wall time moved: 6.1 s in all three runs, against 7.1 to 8.4 s in HEAD's six. With the eight samples at once it didn't move beyond the spread.

**How the statements were found.** `measure --pg-set` turned on Postgres's log of every statement with its parameters (`log_min_duration_statement = 0`, `log_line_prefix = '%m [%p] %v %x '`, `log_parameter_max_length = 80`) for one run, and `tools/task-cost/lock-statements` groups the log into each backend's transactions, keeps those that lock a root, finds each end's task by its `UPDATE queue.tasks`, and counts what it sent between the lock and `COMMIT`, by class. The log slows every statement, so these runs give counts and sequences, not times; the times are the stamps' and `pg_stat_statements`', from the collections without the log. A statement's execution below is its mean in `pg_stat_statements` over the three kept runs of `i41-p5-j8` (HEAD at `--slots 8`, the eight samples at once).

**What a lookup's landing that adds nothing sent under the lock**, in order. The lock was `Orchestrator`'s `SELECT analysis_mode, cancelled_at … FOR UPDATE`:

| # | Statement | Exec, ms | Depends on the locked state? | Step |
|---:|---|---:|---|---|
| 1 | `finish_in`'s task's root and whether it has a scan | 0.021 | no: fixed while the worker owns the task | A1 |
| 2 | `SELECT pass … FOR UPDATE`, the root locked again, always free | 0.012 | redundant | A1 |
| 3 | the task's end (`UPDATE queue.tasks`) | 0.067 | a write | stays |
| 4 | the result (`INSERT analysis.results`) | 0.146 | a write | stays |
| 5, 6 | `add_to_observable`'s two updates, with empty arrays | 0.083, 0.023 | change nothing | A3 |
| 7 | the analyzed observable's depth | 0.010 | yes (an upsert's `LEAST` can lower it), but used only for what the result adds | A4 |
| 8 | the root's counts | 0.035 | a write | stays |
| 9, 10 | `take_kept_types`' two reads | 0.021, 0.017 | yes, but they find nothing when no touched observable is a file | A6 |
| 11–13 | the pre rules' head, slice of observables, files | 0.010, 0.043, 0.017 | yes | B3 |
| 14 | `hooks_due = true` | 0.035 | changes nothing once it is true, as in nearly every landing | A5 |
| 15–17 | eligibility's observables, results and tasks | 0.016, 0.011, 0.028 | yes | B1 |
| 18–23 | the declarations' facts (`takes::held`) | 0.048, 0.011, 0.012, 0.027, 0.024, 0.010 | yes | B2 |
| 24, 25 | `check_completion`'s `EXISTS`, then `wake_held_back` | 0.013, 0.014 | yes | A7 |
| | `COMMIT`, its WAL flush, still under the lock | 0.21–0.35 at the stamps | | |

A result that adds observables adds an upsert (0.081) and an addition (0.037) for each, and each task it queues `INSERT queue.tasks` (0.062) **and** `begin_pass`'s update of the root (0.030). One `pcap_http` landing on `many_hosts.pcap` sent 1,773 statements under the lock (764 tasks, 107 observables, two each), `pcap_files`' 1,439. A declined end, a failure or a cancellation sent its task's end, `SELECT module, observable_id` (which the end's `RETURNING` had just given), and the completion check's two statements: 4, plus a whole eligibility pass when a module depends on the one that ended (`yara_scanner_v3_4` here, 12 to 43 statements). A delay sends 1 or 2.

Each statement holds the lock about 0.09 ms beyond its execution, at `--slots 8`: a lookup's landing held it 3.09 ms at the median (`i41-p5-j8`) for 25 statements with 0.81 ms of execution, a declined end 0.51 ms for 4 with 0.10. On `many_hosts.pcap`, one root, the means of the ends' holds times their counts, with `COMMIT`, add up to about 5.4 s of each 7.1 s run, the core's own ends estimated: the root's lock is held most of the run.

**The plan, and what was ruled out.** Each step keeps the root's lock first, in the order root, task, scan; every read that decides eligibility, a hold, the hooks or completion after the lock is granted, in the transaction; and the same rows and triggers. Ranked by the statements each removes under the lock a run, from the traced runs of HEAD (eight samples at once; `many_hosts.pcap`):

| Rank | Step | Eight at once | `many_hosts` |
|---:|---|---:|---:|
| 1 | B2: the declarations' facts in one statement | 4,251 | 6,118 |
| 2 | A3: an empty addition's updates not sent | 1,510 | 2,390 |
| 3 | B1: eligibility's three reads in one | 1,686 | 2,447 |
| 4 | B3: the pre rules' slice in one | 1,570 | 2,344 |
| 5 | A1: the root locked once, with its pass and the task's scan | 1,459 | 2,344 |
| 6 | A7: the completion check in one statement | 1,141 | 1,690 |
| 7 | A6: the kept types' reads only when a file is touched | 1,054 | 1,953 |
| 8 | A8: `begin_pass` once a transaction; B4: a landing's tasks queued in one statement | 877 + 877 | 1,571 + 1,571 |
| 9 | A5: the hooks' mark only when it isn't held | 791 | 1,172 |
| 10 | C1: the task's end and its result in one statement | 734 | 1,172 |
| 11 | A4: the depth read only when the result adds something | 599 | 1,010 |
| 12 | A2: the ended task's module from the end's `RETURNING` | 339 | 517 |
| 13 | C3: each added observable's writes in one statement | 285 | 574 |

The ranking's base was 24,922 statements under the lock a run with the eight samples, from the trace of HEAD made for this plan, whose log wasn't kept, and 37,571 on `many_hosts.pcap`, from the logged HEAD run below, summed from its classes' rounded means. Steps A (1 and 2 below) remove about 31 to 33%, everything about 70%. *Statements under the lock* below counts the logged runs exactly instead: 24,570 and 37,590 for HEAD, and it gives the change's fall from those. Ruled out:

- *Eligibility's reads before the lock, checked again under it.* What they read (the tasks on an observable, its results, additions, relationships, directives) is what the sibling ends of the same root change, the ones queued ahead on the lock, so under contention the check would nearly always fail. Without it a decision is lost: two dependencies of C each read the other still running before the lock, and C is never queued.
- *Writes before the lock.* The task's row before the root's would deadlock with `cancel_root` (root, then tasks); the observable's row, with a sibling landing on the same observable.
- *Work after the commit.* Completion's side effects must commit with it (one completion event a pass, PLAN.md 2.11), a wake after the commit can be missed and leave a task that runs last waiting out its 32 s, and `hooks_due` must be visible to the completion check. Only the analysis cache's bookkeeping could move, and before the lock rather than after; the harness runs no module the cache keeps. Step 4 found that only its reads can: its writes would deadlock with a sibling holding the lock.
- *Pipelining.* sqlx has no pipeline for statements with parameters; sending several together means one statement (CTEs, `unnest`, JSON) or a function.

The owner chose steps 1 and 2 first and decides on the rest from these numbers.

**The change.** Step 1, statements that repeated what was known:

- **A1.** A landing (`Orchestrator::land_ending`, and `land_kept` for a kept result) locks its root with one statement, `lock_root_for`, which also reads the root's pass, its hooks' marks and whether the task has a scan still queued or running, and ends the task with `Worker::finish_locked`, which takes them. HEAD looked the task's root and scan up again and locked the root a second time for its pass. The scan's subquery may read before the lock is granted; only the task's own delay queues a scan for it, so whether it has one doesn't change while its worker ends it, and a scan that ends meanwhile is passed over by the cancel's own condition, as before.
- **A2.** `Worker::finish_ended` returns the task's root, module and observable from the end's `RETURNING`, and `ended_without_result` takes them, where it read them again.
- **A7.** `check_completion` asks whether anything is left and wakes the tasks held back for the others in one statement, `wake_held_back`, which a hold sends too and whose answer it ignores. The wake runs whatever the answer: with nothing queued, delayed or running there is no delayed task for it to wake. It changes only `run_after`, which the answer doesn't read, and both read one snapshot.
- **A8.** `begin_pass` sends its update once a transaction a root (`Tx` records it). After it, the root's `completed_pass` differs from its `pass`, so the update would write nothing, until `check_completion` completes the pass in the same transaction, which clears the record; nothing else sets `completed_pass`, and the update holds the root's row until the transaction ends. A savepoint starts from its transaction's record and hands its own back only when it commits.

Step 2, statements that change or read nothing:

- **A3.** `add_to_observable` sends the tags-and-directives update only with a tag or a directive to add, and the YARA meta update only with meta. `analysis.merged` of an empty array is the array it's given, and the change count (migration 0078) counts only a value that differs.
- **A4.** The analyzed observable's depth is read only when the result adds an observable or a file.
- **A5.** `hooks::mark_due` sends nothing when the lock's statement read the mark it would write (`hooks::Marked`). The marks are cleared only where a pass ends or the hooks run, under the same lock, never between a caller's lock and the mark. Both lock statements (`lock_root` and `lock_root_for`) read the marks from the row they lock, which Postgres reads again when a `FOR UPDATE` waited, so a lock that waited while the hooks cleared the marks sees them cleared. A kept result landed by eligibility (`try_hit`) passes `Marked::UNKNOWN` and writes as before.
- **A6.** A landing calls `take_kept_types` only when what it touched holds a file: the analyzed observable's type, the result's observables and files, and the types of the refs its redirected and other additions name are all known without a read. Both its statements read only files, so without one they find nothing.

**The runs.** Three fresh stacks, in the order HEAD, the change, HEAD, each with `instrumentation.patch` and `pool-instrumentation.patch` for its build (the change's adapted to its `db.rs`, `orchestrator.rs` and `queue.rs`: the stamps `lock` and `locked` go around `lock_root_for`'s statement, as they go around `lock_root`'s in the patches in `tools/task-cost/` now, where the two are separate statements; the adapted ones are those in `tools/task-cost/`, and HEAD's are `git show 7653c709:tools/task-cost/instrumentation.patch` and its pool patch), the core's pool at 5. Each had a warm-up run and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`; then, on the first HEAD stack and the change's, one more run of each with every statement logged, for the counts. Every kept run had every sample and every task done: 1,115 to 1,132 tasks with the eight samples, 1,689 on `many_hosts.pcap`.

```sh
git apply tools/task-cost/instrumentation.patch && git apply tools/task-cost/pool-instrumentation.patch
make prebuilt && cp -a target/prebuilt target/prebuilt-i32-head      # and -change from the change's tree
git apply -R tools/task-cost/pool-instrumentation.patch && git apply -R tools/task-cost/instrumentation.patch
collect() {   # $1 the set, $2 the build
  docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
  rm -rf target/prebuilt && cp -a target/prebuilt-i32-$2 target/prebuilt
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label i32-$1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label i32-$1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
}
collect head-a head; collect change change; collect head-b head
# on head-a's and change's stacks, one logged run of each, as *How the statements were found* says
tools/task-cost/lock-statements target/task-cost/i32-change-j8-trace target/task-cost/i41-p5-j8/pools.json
```

**Statements under the lock**, mean an end (median), from the logged runs:

| | Eight at once: HEAD | the change | `many_hosts.pcap`: HEAD | the change |
|---|---|---|---|---|
| Lookup, with a result | 25.2 (25) | 16.6 (16) | 25.1 (25) | 16.4 (16) |
| Parser, declined | 9.3 (4) | 7.6 (2) | 6.2 (4) | 4.2 (2) |
| Parser, with a result | 37.4 (27) | 25.9 (19) | 29.4 (26) | 20.8 (19) |
| Lookup or sandbox, declined | 4.0 (4) | 2.0 (2) | 4.0 (4) | 2.0 (2) |
| The core's own landings | 31.3 (29) | 23.4 (21) | 97.9 (29), at most 1,773 | 65.9 (21), at most 1,006 |
| Every end of a run, summed | 24,570 | 16,993 (−31%) | 37,590 | 24,974 (−34%) |

The counts fell by what *The plan*'s ranking estimated for steps 1 and 2 from HEAD's trace. A declined end's median, 2, is its task's end and the completion check.

**The ends**, median (range of the runs' medians), with the mean where it says so, in ms. HEAD's two sets, then the change:

| Eight samples at once | HEAD | The change | HEAD again |
|---|---|---|---|
| Lookup (1,809): under the lock, to `COMMIT` | 3.11 (3.00–3.32) | **2.35 (2.29–2.42)** | 3.22 (3.16–3.29) |
| the root's lock statement, mean | 5.80 | 4.56 | 5.87 |
| the end handled | 12.64 (12.11–13.32) | **9.52 (8.97–9.99)** | 12.39 (12.04–12.89) |
| its claim to the end answered | 34.53 (32.72–38.07) | **28.47 (26.75–29.48)** | 33.61 (31.94–37.12) |
| Parser declined (690): under the lock | 0.516 (0.506–0.524) | **0.359 (0.345–0.378)** | 0.520 (0.513–0.540) |
| the root's lock statement, mean | 2.88 | 2.23 | 2.86 |
| the end handled | 4.29 (3.79–5.50) | 3.97 (3.79–4.20) | 4.04 (3.69–4.93) |
| its claim to the end answered | 26.55 (24.61–28.90) | 24.44 (22.51–25.69) | 25.44 (24.78–27.01) |
| Parser with a result (483): under the lock | 4.18 (4.08–4.28) | **3.29 (3.13–3.40)** | 4.26 (4.20–4.44) |
| the root's lock statement, mean | 4.57 | 3.61 | 4.33 |
| the end handled | 13.37 (12.86–13.84) | **10.71 (10.26–11.11)** | 13.57 (12.78–15.47) |
| its claim to the end answered | 38.51 (37.40–39.82) | **31.66 (31.57–31.90)** | 37.53 (34.84–40.99) |
| The root's lock statement, s a run (share of the ends' handling) | 5.15–5.40 (37–39%) | **3.84–4.45 (37–38%)** | 5.25–5.30 (37–39%) |
| The ends' handling, s a run | 13.84–14.42 | **10.25–11.76** | 13.34–14.45 |
| Waiting for a connection, s a run | 2.97–3.14 | **2.00–2.39** | 2.56–3.05 |
| `ace compare`'s seconds, each run | 10.9, 10.6, 12.1 | 11.1, 10.4, 9.8 | 10.9, 10.4, 12.4 |
| Postgres, core CPU-seconds, each run | 3.6, 3.6, 3.5; 2.4, 2.5, 2.4 | **3.4, 3.1, 3.1; 2.3, 2.2, 2.1** | 3.7, 3.6, 3.7; 2.4, 2.4, 2.5 |

| `many_hosts.pcap` | HEAD | The change | HEAD again |
|---|---|---|---|
| Lookup (3,189): under the lock, to `COMMIT` | 3.02 (2.86–3.22) | **2.12 (2.07–2.16)** | 2.81 (2.76–2.91) |
| the root's lock statement, mean | 10.58 | 7.87 | 10.30 |
| the end handled | 19.70 (18.39–21.54) | **13.89 (13.75–13.99)** | 18.27 (17.83–18.92) |
| its claim to the end answered | 52.83 (49.80–57.88) | **39.02 (38.41–39.87)** | 48.92 (48.06–50.48) |
| Parser declined (774): under the lock | 0.653 (0.585–0.733) | **0.512 (0.504–0.524)** | 0.631 (0.605–0.667) |
| the root's lock statement, mean | 7.42 | 4.95 | 6.43 |
| the end handled | 15.64 (14.86–17.43) | **10.53 (10.28–10.81)** | 14.48 (14.17–14.67) |
| its claim to the end answered | 36.06 (32.93–42.91) | **29.49 (28.61–30.74)** | 33.48 (32.02–36.29) |
| Parser with a result (792): under the lock | 4.04 (3.75–4.44) | **3.03 (3.00–3.05)** | 3.70 (3.65–3.76) |
| the root's lock statement, mean | 14.38 | 8.58 | 11.17 |
| the end handled | 28.95 (27.75–31.11) | **20.49 (20.26–20.83)** | 27.13 (26.50–27.48) |
| its claim to the end answered | 62.33 (59.06–66.86) | **46.63 (43.91–48.54)** | 56.54 (52.20–58.07) |
| The root's lock statement, s a run (share) | 17.36–19.92 (45–47%) | **12.86–13.03 (44%)** | 16.55–17.19 (44–45%) |
| The ends' handling, s a run | 37.16–43.34 | **29.03–29.92** | 37.69–37.85 |
| Waiting for a connection, s a run | 8.87–10.40 | **6.62–7.10** | 8.93–9.58 |
| `ace compare`'s seconds, each run | 8.4, 7.4, 7.4 | **6.1, 6.1, 6.1** | 7.1, 7.1, 7.9 |
| Postgres, core CPU-seconds, each run | 5.8, 5.1, 5.3; 3.4, 3.0, 3.0 | **4.4, 4.4, 4.4; 2.6, 2.6, 2.6** | 4.9, 5.0, 5.2; 2.9, 2.9, 3.0 |

In bold, the figures outside both HEAD sets' ranges: for a median, the median and its runs' range lie below every HEAD set's; for a run's figure, every run of the change lies below every run of HEAD's.

- **The hold** fell, with the eight samples, by 0.76 to 0.87 ms for a lookup's landing (24 to 27%), 0.89 to 0.97 ms for a parser task's with a result, and 0.16 ms for a declined end (30 to 31% of its 0.52), close to what 8.5 statements fewer a landing and 2 fewer a declined end at 0.09 ms each would save.
- **The wait for the lock** fell about as much as the hold, within the spread: the lock statement took 3.84 to 4.45 s a run with the eight samples against 5.15 to 5.40 (14 to 29% less), and 12.86 to 13.03 s on `many_hosts.pcap` against 16.55 to 19.92 (21 to 35% less), where the holds fell 18 to 30%. Its share of the ends' handling didn't move (37 to 39%, 44 to 47%), because the whole handling fell with it. The wait for a connection fell with the lock's queue, by about a quarter, as #31 predicted.
- **What a task sees.** A lookup's claim to its end answered fell by 5 to 6 ms with the eight samples and by 10 to 14 ms on `many_hosts.pcap`; a parser task with a result's by 6 to 7 ms and 10 to 16 ms.
- **The run.** On `many_hosts.pcap`, one root, the wall time moved: every one of the change's three runs took 6.1 s in `ace compare`, against 7.1 to 8.4 s in HEAD's six (and 7.1 to 8.1 s in #41's twelve HEAD runs of the same collection), about 1 to 1.3 s faster, beyond the spread and `ace compare`'s steps of about 0.25 s. Postgres used 4.4 CPU-seconds a run against 4.9 to 5.8, and the core 2.6 against 2.9 to 3.4. With the eight samples at once, the runs took 9.8 to 11.1 s against 10.4 to 12.4: within the spread. Postgres's CPU fell there too, 3.1 to 3.4 against 3.5 to 3.7.

**The tests.** The existing tests pass unchanged: `make test` ran 3,057 tests, all passed. `crates/ace-core/tests/end_statements.rs` counts the statements sqlx logged in a transaction (`ace_testkit::LogCapture`) after the root's lock: a landing that adds nothing on an FQDN, in a pass whose hooks are due already, sends 7 (16 at HEAD, which failed it); a declined end 2 (4 at HEAD); a landing that queues three tasks begins the pass once (6 times at HEAD: `try_hit` began it too), and so do three tasks queued in one transaction (3 at HEAD). For each step that leaves a statement out, a test runs HEAD's statement by hand in the state where it's left out and checks that it changes nothing: the empty addition's two updates leave the observable's and its file's rows as they were, the change count included (a tag changes both); the hooks' and the SVS gate's marks the root holds leave its row as it was; `take_kept_types`' two reads find nothing among an FQDN and an IP, and the file among the file; `begin_pass`'s update after the first task leaves the root's row as it was; and with nothing queued, delayed or running, the wake finds no task, even one held back once and cancelled with its wait still to run. Three more check each skip's limit: a task queued after its pass completed in the same transaction begins the next pass, a pass begun in a savepoint rolled back is begun again, and a file a landing adds whose bytes have a kept type takes it and needs no step. `lease_api::a_result_that_lands_while_its_scan_waits_or_runs_stops_the_scan` (ace-pool) checks that a landing stops its task's scan, read now in the lock's statement: a waiting scan is cancelled, a running one asked to stop. Two tests make a lock wait while another transaction holds the root and clears the hooks' marks, as the hooks task does, and check that the hooks are marked due once it commits: a mode set (`lock_root`) and a landing (`lock_root_for`). The statement counts read every statement sqlx logs, the short ones it logs only in `summary` included, all but its reads of Postgres's types and the transaction's `BEGIN` and `COMMIT`.

Each step was shown to fail a test under a mutant, each made in the dev container and undone: A1's scan read as none failed the scan test, and its running arm dropped failed the running case alone; the marks read from a subquery instead of the locked row failed both waiting-lock tests; a `SELECT pg_advisory_xact_lock(1)` added under the lock failed both count tests; A2's module passed as empty failed `a_dependency_that_stores_no_result_lets_its_dependents_run` and the automation limit's test; A3's tags update never sent failed 8 eligibility tests, and its YARA meta update never sent 5; A4's depth never read failed the queueing test above and 2 more; A5's mark never written failed 3 hooks tests; A6's kept types never read in a landing failed the kept-type test above (no other test landed a typed file); A7's wake dropped from the completion check failed `a_task_held_back_for_the_others_is_due_when_the_last_of_them_ends`; A8's record not cleared at a completion failed the next-pass test, and a savepoint that handed back its record when rolled back failed the savepoint test.

`make e2e PREBUILT=1 ARGS="--only compare"` on the change (not instrumented): 474 samples compared, none failed, 8,290 differences, 0 unexplained.

**What these numbers include.** The instrumented builds, with both patches' stamps and the pool's 5 ms log in every set. `pg_stat_statements` was loaded for every collection. Each stack's database held its collections' roots on top of each other, starting empty. The logged runs slow every statement, so they give the counts only, from one run of each build. Not measured: 4 slots, a module the analysis cache keeps (its bookkeeping is still under the lock), production-sized roots and rulesets, and the core's pool above 5, which #41 left for after #32: these collections at a pool of 10 are the next measurement.

### Step 3: a landing's tasks queued in one statement (B4)

Measured 2026-12-03, ace-rs at `9f3eadb0` (HEAD, steps 1 and 2) and that commit with B4, on the same machine and setup, PostgreSQL 19.0, the core's pool at 5.

**The short answer.** The tail moved, and on `many_hosts.pcap` two medians did too; the run's wall time and CPU didn't. A landing that queues many tasks no longer sends one `INSERT queue.tasks` a task under the root's lock: `pcap_http`'s landing on `many_hosts.pcap` went from 1,004 statements under the lock to 241, and its hold from 106 to 124 ms in HEAD's six runs to 35 to 44 ms; `pcap_files`' from 1,006 statements to 629 and 112 to 128 ms to 77 to 84 ms. The ends that waited behind them waited less: on `many_hosts.pcap` the longest lock statement of a lookup fell from 134 and 146 ms to 91, a lookup's claim to its end answered fell at the 99th percentile from 171 and 175 ms to 113, and a parser task with a result's end handled from 149 to 102 ms. On `many_hosts.pcap` a parser task with a result's claim to its end answered fell at the median to 45.3 ms (44.2 to 45.6 over the runs), against HEAD's 46.0 to 49.5 and 47.3 to 49.0, and the ends' handling summed to 27.96 to 28.28 s a run, against HEAD's 28.54 to 30.38: both past HEAD's spread. With the eight samples at once, the change's 99th percentiles sit between HEAD's two sets or below both, and its medians within HEAD's spread. The run's wall time and its CPU moved within the spread: a typical landing queues none to a few tasks, and the statements under the lock a run fell by 6%.

**The change.** Eligibility (`Orchestrator::queue_eligible`) collects the tasks it decides to queue in `queue::Pending` and sends them as one `INSERT … SELECT FROM unnest(…) WITH ORDINALITY … ORDER BY` the order they were decided, so the ids keep that order; each row's columns are those `enqueue`'s single insert set (one statement now serves both: `enqueue` is a `Pending` of one), the pass begins after the insert as it did after the first, and `tasks_notify` fires for each row as before. A pair is pushed only when the tasks read under the root's lock have none for it, on an observable read under the same lock, and nothing else queues a task in the root while it is held, so each is inserted, and the limit's count (`Counts::add`) and record (`limits::release`) taken at the push are what the insert would have made them; a pair that isn't inserted is logged at ERROR. The pending tasks are sent before anything that reads or writes tasks in the same transaction:

- the first read of a limit's count (`Counts::get`, flushed only when the count isn't held yet);
- a requeue: a cancelled type step, a cancelled task, a task that ended incomplete, so the ids in eligibility's answer and the notifications keep their order;
- an audited task's mark (`declared::mark`), which needs the new task's id; clearing the mark of a task queued earlier doesn't wait, since it updates an existing row, reads nothing pending and fires no trigger;
- the analysis cache's lookups, after the main loop: `limits::count` and `try_hit`, whose landing runs eligibility again over the root's tasks.

They were found by reading every statement eligibility and what it calls send between the first push and its end (`queue_eligible_unboxed`, `takes::held` and what it calls, `limits`, `type_step`, the requeues and `declared::mark`) for `queue.tasks`, and every function, view and trigger in the migrations for a read of it: `takes::held` reads observables, files, relationships, additions, directive sources and results but no task; `limits::hold` and `release` touch `analysis.automation_limited` alone; no function or view reads `queue.tasks`, and its only triggers notify. Not batched: the cache's misses, each queued after its own lookup (`try_hit`'s reads come first each time), the hooks' task and YARA QA's. The harness runs no module the cache keeps, so its landings went through the batch.

**The runs.** As steps 1 and 2's, with `9f3eadb0`'s `instrumentation.patch` and `pool-instrumentation.patch`, which applied to both trees unchanged: three fresh stacks, HEAD, the change, HEAD; on each a warm-up and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`; on the first HEAD stack and the change's, one logged run of each for the counts. Every kept run had every sample and every task done: 1,115 to 1,123 tasks with the eight samples, 1,689 on `many_hosts.pcap`. The tail figures are from the kept runs' `taskcost end` stamps, every end of a class over the three runs pooled (the 99th percentile is the nearest rank), as `measure --analyze --tail pcap_http pcap_files` prints them, with each run's ends of those two modules.

```sh
git apply tools/task-cost/instrumentation.patch && git apply tools/task-cost/pool-instrumentation.patch
make prebuilt && cp -a target/prebuilt target/prebuilt-b4-head      # and -change from the change's tree
git apply -R tools/task-cost/pool-instrumentation.patch && git apply -R tools/task-cost/instrumentation.patch
collect() {   # $1 the set, $2 the build
  docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
  rm -rf target/prebuilt && cp -a target/prebuilt-b4-$2 target/prebuilt
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label b4-$1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label b4-$1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
}
collect head-a head; collect change change; collect head-b head
# on head-a's and change's stacks, one logged run of each, as *How the statements were found* says
tools/task-cost/lock-statements target/task-cost/b4-change-big-trace target/task-cost/b4-head-a-j8/pools.json
# the tail and the two landings, for each set
for set in head-a-j8 change-j8 head-b-j8 head-a-big change-big head-b-big; do
  tools/task-cost/measure --label b4-$set --analyze --pools-from b4-head-a-j8 --tail pcap_http pcap_files
done
```

**Statements under the lock**, from the logged runs:

| | Eight at once: HEAD | the change | `many_hosts.pcap`: HEAD | the change |
|---|---|---|---|---|
| `INSERT queue.tasks` under the lock, a run | 1,067 | 161 | 1,685 | 113 |
| The largest landing | 164 (`email_analyzer`, 65 tasks) | 100 | 1,006 (`pcap_files`, 378 tasks); 1,004 (`pcap_http`, 764) | 629; 241 |
| Parser, with a result: mean (median) | 26.2 (19) | 22.3 (19) | 20.8 (19) | 20.0 (19) |
| The core's own landings: mean, most | 23.4, 36 | 22.6, 35 | 65.9, 1,006 | 42.5, 629 |
| Every end of a run, summed | 16,932 | 15,933 (−6%) | 25,015 | 23,450 (−6%) |

A lookup's landing and a declined end send what they sent before (16 and 2 at the median): they queue nothing or a task or two.

**The tail**, ms, every end of the class over the three kept runs: p99 / max. HEAD's two sets, then the change:

| Eight samples at once | HEAD | The change | HEAD again |
|---|---|---|---|
| Parser with a result (483): under the lock | 27.2 / 38.1 | **22.0 / 26.4** | 25.3 / 33.9 |
| the root's lock statement | 19.5 / 22.1 | 14.9 / 17.2 | 15.1 / 17.0 |
| the end handled | 48.1 / 60.2 | 48.9 / 58.5 | 45.6 / 59.8 |
| Lookup (1,809): under the lock | 7.3 / 15.4 | 5.9 / 10.6 | 6.8 / 12.5 |
| the root's lock statement | 17.2 / 29.3 | 15.8 / 22.0 | 15.9 / 27.6 |
| its claim to the end answered | 76.3 / 111.5 | 73.2 / 88.7 | 66.1 / 81.7 |

| `many_hosts.pcap` | HEAD | The change | HEAD again |
|---|---|---|---|
| `pcap_http`'s landing under the lock, each run | 119.8, 111.5, 105.6 | **43.5, 35.9, 34.6** | 123.5, 120.9, 119.2 |
| its end handled, each run | 134.8, 138.2, 133.1 | **77.0, 45.3, 47.5** | 152.7, 152.3, 139.4 |
| `pcap_files`' landing under the lock, each run | 117.5, 127.6, 124.6 | **76.7, 83.5, 77.3** | 111.7, 122.6, 128.2 |
| its end handled, each run | 393.5, 393.1, 363.9 | **253.2, 253.5, 254.6** | 384.8, 383.7, 388.1 |
| Parser with a result (792): the root's lock statement | 119.1 / 141.4 | 22.8 / **50.0** | 19.1 / 131.6 |
| the end handled | 148.5 / 393.5 | **102.3 / 254.6** | 148.6 / 388.1 |
| its claim to the end answered | 207.5 / 465.5 | **131.5 / 327.2** | 205.4 / 461.0 |
| Lookup (3,189): the root's lock statement | 20.0 / 134.3 | 19.6 / **91.4** | 23.3 / 146.3 |
| the end handled | 41.9 / 146.3 | 44.6 / **106.8** | 62.1 / 163.5 |
| its claim to the end answered | 170.8 / 195.8 | **112.6 / 145.3** | 174.5 / 197.0 |

In bold, the change's figures below both HEAD sets'. A lookup's 99th percentile under the lock (4.0 to 4.2 ms) didn't move: its own landing is as long as before; what fell is the wait behind the two pcap landings.

**The medians and the runs**, median (range of the runs' medians), ms:

| | HEAD | The change | HEAD again |
|---|---|---|---|
| Eight at once: lookup under the lock | 2.52 (2.43–2.70) | 2.34 (2.30–2.36) | 2.30 (2.26–2.32) |
| parser with a result under the lock | 3.58 (3.44–3.64) | 3.23 (3.14–3.30) | 3.28 (2.98–3.41) |
| a lookup's claim to its end answered | 29.7 (26.5–35.2) | 27.2 (25.6–28.9) | 28.0 (26.6–29.0) |
| the root's lock statement, s a run | 4.26, 3.91, 4.84 | 4.08, 4.00, 4.03 | 3.93, 3.91, 3.92 |
| the ends' handling, s a run | 11.32, 10.40, 12.90 | 10.93, 10.61, 10.30 | 10.56, 10.98, 10.57 |
| waiting for a connection, s a run | 2.26, 1.95, 2.59 | 2.13, 2.06, 1.87 | 2.09, 2.25, 2.01 |
| `ace compare`'s seconds | 11.4, 10.4, 11.4 | 11.4, 11.9, 10.3 | 11.9, 10.6, 10.9 |
| Postgres; core CPU-seconds | 3.4, 3.3, 3.6; 2.2, 2.2, 2.3 | 3.2, 3.1, 3.0; 2.1, 2.2, 2.0 | 3.2, 3.2, 3.1; 2.1, 2.2, 2.1 |
| `many_hosts.pcap`: lookup under the lock | 2.18 (2.11–2.25) | 2.16 (2.14–2.20) | 2.18 (2.16–2.20) |
| parser with a result: its claim to its end answered | 47.5 (46.0–49.5) | **45.3 (44.2–45.6)** | 48.2 (47.3–49.0) |
| a lookup's claim to its end answered | 40.7 (39.6–41.7) | 40.0 (39.9–40.3) | 40.7 (40.5–41.0) |
| the root's lock statement, s a run | 13.86, 13.20, 12.87 | 12.52, 12.99, 12.57 | 13.49, 13.53, 13.17 |
| the ends' handling, s a run | 30.18, 29.23, 29.03 | **28.28, 28.17, 27.96** | 30.38, 29.80, 28.54 |
| waiting for a connection, s a run | 7.49, 7.12, 6.77 | 6.74, 6.58, 6.82 | 7.29, 7.41, 6.37 |
| `ace compare`'s seconds | 6.3, 6.3, 6.1 | 6.4, 6.3, 6.1 | 6.3, 6.3, 6.1 |
| Postgres; core CPU-seconds | 4.6, 4.5, 4.4; 2.6, 2.6, 2.6 | 4.5, 4.5, 4.4; 2.6, 2.6, 2.5 | 4.6, 4.5, 4.4; 2.7, 2.6, 2.6 |

On `many_hosts.pcap` the ends' handling summed fell by up to 2 s a run (every run of the change below HEAD's six), and the root's lock statement by about as much within the spread; the run took as long, and why the shorter waits didn't shorten it wasn't measured. Postgres's CPU and the core's didn't move beyond the spread: 1,685 inserts under the lock a run became 113.

**The tests.** `make test` ran 3,072 tests, all passed. `end_statements::a_landing_queues_its_tasks_in_one_statement` lands results that add 3 and 12 FQDNs with the cache off and checks one `INSERT queue.tasks` for each, and that only the added observables' own writes grow; it failed on HEAD (3 inserts). `end_statements::a_landing_queues_a_limited_components_tasks_in_one_statement` does the same for six tasks of a component with an automation limit, whose count is read once before the first: it failed (6 inserts) with the flush made before every limited task's count instead of only before the first. `queue::a_pending_task_that_isnt_queued_is_logged_at_error` flushes a pair on another root's observable and checks the ERROR record's root, observable and module; it failed with the record removed. `tests/enqueue_batch.rs` checks the change against HEAD's rows: four sequences of a start, a landing that adds FQDNs (one with a directive a declaration reads, one lifted from the limit), two skips that free a limit's place, a cancel and a mode change that queues the cancelled tasks again among new ones, and a new pass that reruns an incomplete task, with the declarations applied, audited, and audited with the cache off, and a root whose start lands a kept result among misses and a limit's tasks. After each step it compares every task row (ids, order, and the columns the insert, the requeues and the audit mark set, each time by the transaction it was set in), the ids eligibility returned and the notifications on `ace_rs_tasks` with `tests/enqueue_batch/*.txt`, which `9f3eadb0` wrote; the file's module doc says how to write them there again (`ACE_RS_WRITE_ENQUEUE_BATCH`). One test a flush point shows the read sees the tasks pending before it, and each failed with that flush removed: a limit's first count (the unlimited instance's task on an IP takes the only place), a cacheable component's limit counted at its lookup, a hit's landing's eligibility (the root's ids run without a gap and nothing is logged at ERROR), an audited declined task's mark, and the order of a cancelled task, an incomplete task and a cancelled type step requeued after the tasks pending before them; the equivalence tests failed under four of the six mutants too. `make e2e PREBUILT=1 ARGS="--only compare"` on the change (not instrumented): 474 samples compared, none failed, 8,294 differences, 0 unexplained.

**What these numbers include.** As steps 1 and 2's: the instrumented builds with both patches' stamps and the pool's 5 ms log, `pg_stat_statements` loaded, each stack's collections on top of each other, and one logged run of each build for the counts. The tail is from three runs a set, so a maximum is one end, and a 99th percentile over 483 ends is the fifth largest. Not measured: a module the analysis cache keeps, whose misses are still queued one at a time, 4 slots, production-sized roots, and the core's pool above 5.

### Step 4: the task's end and its result in one statement (C1)

Measured 2026-12-03, ace-rs at `87327bf7` (HEAD, steps 1 to 3) and that commit with C1, on the same machine and setup, PostgreSQL 19.0, the core's pool at 5.

**The short answer.** A landing sends one statement fewer under the root's lock, and on `many_hosts.pcap` that shows: a lookup's hold fell by about 0.14 ms at the median (2.12 and 2.15 ms to 1.99), its lock statement by 0.5 to 0.7 ms, its end handled by 0.6 to 1.0 ms and its claim to its end answered by 1.2 to 2.6 ms, each with every run's median below both HEAD sets'; and the time all the ends spent in the root's lock statement, waiting included, fell from 9.1 and 9.2 s a run to 8.8 (`pg_stat_statements`), every run of the change below every run of HEAD's. With the eight samples at once nothing moved beyond the spread, and neither the run's wall time nor its CPU did on either collection. The statements under the lock a run fell by 5%. The analysis cache's writes stay under the lock: moving them before it would deadlock.

**The change.** A result's landing (`Orchestrator::land_ending`, and `land_kept` for a hit at the lease) ends its task and stores its result in one statement, `Worker::finish_storing`: a `WITH ended AS (UPDATE queue.tasks … RETURNING …), stored AS (INSERT INTO analysis.results … SELECT … FROM ended ON CONFLICT … RETURNING …)`. The update is `finish_locked`'s, and it sets the `incomplete` mark too, where an incomplete result's end sent its own update. The insert is `tree::store_result`'s, with the task's root, observable and module taken from the row the update returned:

- *A lost lease.* With the lease lost, the update matches no row, so the insert selects none and stores nothing; the statement returns no row, the caller gets `LeaseLost`, and the transaction rolls back as before.
- *The triggers.* `queue.tasks`' triggers notify only a task left claimable (`tasks_notify`, on `state` and `run_after`) or a cancel asked (`tasks_notify_cancel`); a done task is neither, and no trigger watches `incomplete`, which the mark updated alone. `analysis.results`' three (`results_notify`, `results_count_change`, `results_notify_replaced`) are `AFTER` row triggers. All of them fire at the statement's end, the task's queued before the result's, as they fired at the ends of the two statements; none reads the other table, and `results_count_change` updates `analysis.observables`. No table has a `BEFORE` trigger on these.
- *What ran between them.* The audit's `report_if_marked` read the task's mark again; the end's statement returns it (`declined`), so the report needs no statement. The cache's writes (`PlannedKeep::write`) now follow the result's row instead of preceding it: they touch `cache.*` and `store.*`, which no trigger of the result's reads, and the result's row of the root is written only under its lock. `rule`, the observable rules and the read of the relationships' targets that the landing began with, runs before the end's statement; it reads observables, which the end doesn't write. A type step's end queues its file's tasks after its update (`after_end`); a type step's result never lands here (`Api::land_type`), and its component isn't cacheable. Everything checked in Rust before the landing, the JSON Schema check included, stays in `Api::land`.

The cache's bookkeeping, split: what it reads (`scans::image_ids` for a scanning module, the file's path, `cache::extended`'s lists and keyed reads) moved before the lock, in the same transaction (`Orchestrator::plan_keep`). None of it reads the root's state: the scans are the task's own, the path was settled at the lease (`tree::choose_analysis_file`), and the lists and reads are of no root. What it writes stays under the lock (`PlannedKeep::write`), because the plan's premise that it could move doesn't hold:

- `cache::count` reads the root's pass, which a sibling's end can begin, and upserts the row of (root, pass, module) that eligibility's lookups (`try_hit`, `missed`) upsert under the root's lock. Taken before the lock, an end holding that row waits for the root while a sibling holding the root waits for the row. Two `psql` sessions on a copy of the test template, one holding the root's `FOR UPDATE` and then counting, the other counting and then locking, ended in `deadlock detected`.
- `cache::keep` updates the `store.objects` row of each file it keeps, which a sibling's landing that adds the same bytes (`take_hold`) or a hit that holds them (`cache::hold_files`, `FOR UPDATE`) updates under the lock: the same cycle, by the same mechanism, not run.
- `cache::record_probes` locks its module's row in `cache.probes`, even when the versions are the same (`ON CONFLICT DO UPDATE … WHERE` locks the row it skips). Nothing under a root's lock writes it, so it can't deadlock, but before the lock every root's end of the module would hold it through its own wait for its root.

The harness runs no module the cache keeps, so this part isn't in the numbers below.

**The runs.** As step 3's, with `87327bf7`'s `instrumentation.patch` and `pool-instrumentation.patch`, which applied to both trees unchanged (HEAD built from this tree with the change stashed): three fresh stacks, HEAD, the change, HEAD; on each a warm-up and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`; on the first HEAD stack and the change's, one logged run of each for the counts. `lock-statements` now counts the end's statement as an end with a result. Every kept run had every sample and every task done: 1,107 to 1,126 tasks with the eight samples, 1,689 on `many_hosts.pcap`.

```sh
# step 3's collect(), with target/prebuilt-c1-$2 and the labels c1-$1-j8 and c1-$1-big
collect head-a head; collect change change; collect head-b head
# on head-a's and change's stacks, one logged run of each, as *How the statements were found* says
tools/task-cost/lock-statements target/task-cost/c1-change-big-trace target/task-cost/c1-head-a-j8/pools.json
for set in head-a-j8 change-j8 head-b-j8 head-a-big change-big head-b-big; do
  tools/task-cost/measure --label c1-$set --analyze --pools-from c1-head-a-j8 --tail pcap_http pcap_files
done
```

**Statements under the lock**, from the logged runs, mean an end (median):

| | Eight at once: HEAD | the change | `many_hosts.pcap`: HEAD | the change |
|---|---|---|---|---|
| Lookup, with a result | 16.6 (16) | 15.6 (15) | 16.4 (16) | 15.4 (15) |
| Parser, with a result | 21.9 (19) | 21.0 (18) | 20.0 (19) | 19.0 (18) |
| The core's own landings | 22.6 (21) | 21.7 (20) | 42.5 (21) | 41.5 (20) |
| Declined, failed, delayed | as before | as before | as before | as before |
| Every end of a run, summed | 16,100 | 15,310 (−5%) | 23,450 | 22,278 (−5%) |

The end's statement executes in what its two parts did (`pg_stat_statements`, means over the kept runs): 0.194 ms on `many_hosts.pcap` against 0.067 for the update and 0.129 for the insert at HEAD, 0.234 ms with the eight samples against 0.067 and 0.165. What it saves is the round trip and the core's turn between them.

**The ends**, median (range of the runs' medians), ms. HEAD's two sets, then the change:

| `many_hosts.pcap` | HEAD | The change | HEAD again |
|---|---|---|---|
| Lookup (3,189): under the lock, to `COMMIT` | 2.12 (2.08–2.14) | **1.99 (1.92–2.03)** | 2.15 (2.08–2.25) |
| the root's lock statement | 6.50 (6.43–6.68) | **6.01 (5.96–6.05)** | 6.72 (6.36–7.15) |
| the end handled | 13.80 (13.74–13.86) | **13.16 (13.07–13.38)** | 14.11 (13.64–14.67) |
| its claim to the end answered | 39.15 (38.70–39.60) | **37.93 (37.34–38.48)** | 40.55 (39.43–42.39) |
| Parser with a result (792): under the lock | 3.12 (3.09–3.15) | **2.99 (2.97–2.99)** | 3.22 (3.12–3.28) |
| the root's lock statement | 7.67 (7.58–7.73) | **7.10 (6.86–7.41)** | 8.06 (7.99–8.17) |
| the end handled | 20.72 (20.26–21.08) | 19.90 (19.61–20.71) | 22.09 (21.71–22.37) |
| its claim to the end answered | 45.60 (44.30–46.79) | 44.09 (41.81–45.60) | 48.03 (44.24–53.27) |
| Parser declined (774): under the lock | 0.52 (0.51–0.53) | 0.52 (0.50–0.53) | 0.54 (0.52–0.56) |
| `lock_root_for`'s statement, s a run (`pg_stat_statements`) | 9.14 (8.96–9.17) | **8.76 (8.49–8.81)** | 9.20 (8.96–9.45) |
| `ace compare`'s seconds, each run | 6.1, 6.1, 6.1 | 6.1, 5.8, 5.8 | 6.1, 6.3, 6.1 |
| Postgres; core CPU-seconds | 4.4, 4.4, 4.3; 2.5, 2.6, 2.5 | 4.3, 4.2, 4.2; 2.5, 2.5, 2.4 | 4.3, 4.5, 4.4; 2.5, 2.6, 2.5 |

| Eight samples at once | HEAD | The change | HEAD again |
|---|---|---|---|
| Lookup (1,809): under the lock | 2.32 (2.25–2.35) | 2.28 (2.17–2.48) | 2.34 (2.32–2.36) |
| the root's lock statement | 3.61 (3.02–3.83) | 3.79 (3.60–3.95) | 3.71 (3.56–3.80) |
| its claim to the end answered | 26.95 (25.13–29.12) | 27.90 (25.75–31.00) | 27.97 (26.39–29.68) |
| Parser with a result (483): under the lock | 3.13 (2.94–3.42) | 3.12 (2.97–3.37) | 3.19 (3.18–3.24) |
| `ace compare`'s seconds, each run | 12.6, 11.4, 11.1 | 11.6, 11.6, 11.4 | 11.1, 11.9, 11.9 |
| Postgres; core CPU-seconds | 3.2, 3.0, 3.1; 2.1, 2.1, 2.1 | 3.5, 3.0, 3.0; 2.3, 2.1, 2.1 | 3.3, 3.0, 3.0; 2.3, 2.1, 2.1 |

In bold, the medians whose range lies below both HEAD sets', and the run's figure whose every run lies below every run of HEAD's. On `many_hosts.pcap`, one root that every end waits on, a lookup's hold fell by about the 0.09 ms a statement costs plus its share of the shorter queue, and the wait for the lock with it; two of the change's three runs took 5.8 s against 6.1 to 6.3 in HEAD's six, one step of `ace compare`'s timing, which is too little to call. With the eight samples at once, where the roots wait on each other less, the 0.1 ms is inside the spread. The tails (`--tail`) didn't move beyond it either: a lookup's 99th percentile of its claim to its end answered was 115.1 ms on `many_hosts.pcap` against 118.0 and 123.2, and `pcap_http`'s and `pcap_files`' landings held the lock as long as at HEAD.

**The tests.** `make test` ran 3,078 tests, all passed; the lease, completion, cache and hooks tests are unchanged. `end_statements::a_landing_that_adds_nothing_sends_only_what_changes_or_decides_something` now expects 6 statements under the lock, the first the end's; it failed at HEAD (7, the update and the insert apart). `an_incomplete_landing_marks_its_task_in_the_ends_statement` expects no update of `incomplete` and no insert of its own, and the task marked; it failed at HEAD. `a_lost_lease_stores_no_result` takes the lease from the task, lands, checks `LeaseLost`, and reads in the same transaction, before its rollback, that no result is there, the task still running and unmarked, and the observable's change count where it was. `a_kept_results_reads_go_before_the_lock_and_its_writes_under_it` lands a result of a module keyed on the `newly-registered` read: the read is the one statement before the lock, and the versions, the kept row and the count are the three after the end's statement; it failed at HEAD (the read under the lock). `eligibility::the_audit_reports_a_marked_task_that_stores_a_result_from_its_end` checks the audit's ERROR record (task, mark, `stored a result`) and that the mark isn't read again; it failed at HEAD. `the_ends_statement_writes_what_the_end_and_the_result_apart_write` ends twin tasks, one by `finish_ended` with its result stored by `store_result`, the other by `finish_storing`, three times (a first run, a second in the same pass, a third in the next) and compares their whole task and result rows live, so the copied SQL can't drift unseen. `tests/end_rows.rs` checks the rows against HEAD's, with workers that send a run's cost and each end's claim moved back 150 s in its own transaction, so each run's time, CPU and analyze seconds are exact: a landing that adds observables, tags, a relationship and a pivot link; an incomplete landing, its incomplete rerun and the run that completes it, each replacing the result; a declined end; a cacheable module's landing that is kept, one not kept and one whose error keeps it from the cache; a hit at the lease in a second root; a lost lease for a landing and for a hit, each read in its transaction before the rollback; and a task incomplete twice in its root's first pass and run again after `new_pass`, whose time and cost start again. After each step it compares every task's row (state, error, lease, `incomplete`, runs, pass, run, analyze and CPU seconds, times by the step's `now()`), every result's, every observable's (tags, change count, depth), the cache's rows (kept results with their keys, probes, activity) and the notifications on `ace_rs_tasks` and `ace_rs_results` with `tests/end_rows/ends.txt`, which `87327bf7` wrote.

Each guard was shown to fail under a mutant, made and undone: the insert selecting from `queue.tasks` by the task's id instead of from the update's `RETURNING` failed the lost-lease test (and `end_rows`, whose lost lease then took a result id); the mark left out of the end's statement failed the incomplete test, `end_rows` and four eligibility tests of reruns; the cache's writes moved before the lock, and its reads moved under it, each failed the cache test (the first `end_rows` too: a lost lease's landing then kept its result before the lease was checked, and took a row id); the audit's report dropped failed the audit test; the run's time left out of the end's statement (`+ 0` for the time since the claim), and the pass's reset left out of the analyze and CPU seconds, each failed `end_rows` and the twin test. `make e2e PREBUILT=1 ARGS="--only compare"` on the change (not instrumented): 474 samples compared, none failed, 8,293 differences, 0 unexplained.

**What these numbers include.** As step 3's: the instrumented builds with both patches' stamps and the pool's 5 ms log, `pg_stat_statements` loaded, each stack's collections on top of each other, and one logged run of each build for the counts. A run's wall time is `ace compare`'s, in steps of about 0.3 s. Not measured: a module the analysis cache keeps, 4 slots, production-sized roots, and the core's pool above 5.

### Steps 5 to 7: the reads under the lock merged (B1 to B3)

Measured 2026-12-03, ace-rs at `daae1907` (HEAD, steps 1 to 4) and that commit with B1 to B3, on the same machine and setup, PostgreSQL 19.0, the core's pool at 5.

**The short answer.** A lookup's landing sends 6 statements under the root's lock where it sent 15, and the statements under the lock a run fell by about half (15,189 to 7,960 with the eight samples, 22,278 to 11,373 on `many_hosts.pcap`). With the eight samples at once that shows: a lookup's hold fell from 2.44 and 2.32 ms to 1.73 and 1.66 at the median, its end handled from 9.8 and 9.5 ms to 7.9 and 7.3, its claim to its end answered from 29.8 and 28.6 to 24.2 and 22.6, and the time the root's lock statement took from 2.65 and 2.77 s a run to about 2.0 (`pg_stat_statements`), each beyond HEAD's spread in at least one of the change's two sets. On `many_hosts.pcap` a parser task with a result's hold fell by 0.1 to 0.4 ms, beyond the spread in both sets, and a lookup's didn't move (2.17 ms against 2.22 and 2.13): B2's custom plan, made at every call on that root, cost about as much under the lock as the round trips saved (*A generic plan for the declarations' facts*, below, where the generic plan takes it to 1.64 ms). Neither collection's wall time moved beyond the spread. Every decision is as before: the merged statements return the rows the reads they replace returned, to the same code, under one snapshot instead of several.

**The change.** Each is one statement where there were several, each in the same place under the lock:

- **B1, eligibility's read** (`orchestrator::eligibility_read`, which replaces `root_tasks`): the observables, their results' modules and their tasks, as one `UNION ALL` of the three reads it was, each branch the statement it was on its own, every row tagged with its branch; Rust sorts the observables by id, as the observables' `ORDER BY id` did. A `UNION ALL`'s branches are planned apart, so each keeps its plan: on the large root below, the merged statement read the three reads' buffers summed, under every plan. The rows as JSON aggregates (`json_agg` of each read) were the other form tried, and cost Postgres 52 to 62 ms on a root of 20,000 observables against 8 to 12 for the three reads, all of it building the JSON. Nesting each observable's tasks under it (a `LATERAL` aggregate a row) was ruled out unmeasured: it looks the tasks up one observable at a time, where a custom plan for a root the statistics don't hold can choose `tasks_by_root` and read the root's every task for each (#30).
- **B2, the declarations' facts** (`takes::held`): one row an observable, its own row and its file's path and size as before, the type kept for its bytes by a `LEFT JOIN` of `store.file_types` (which `type_step::facts_of` read apart), ace3's file_type result built from that row where the file shows it (which `type_step::results_of` read apart), and its relationships, the modules that added it (in the order of their first addition), its directives' sources and the needed modules' results each in a scalar subquery by `(root_id, observable_id)`, which Postgres runs per observable and doesn't turn into a join. The facts no declaration reads aren't looked up (`CASE WHEN`). How files came into the root (`origins`) is still read after it, from the relationships it returns. HEAD sent up to seven statements (six in the harness, whose declarations read no directive's source). It doesn't share B1's statement: which observables it reads is decided in Rust from B1's rows (the exclusions, the type step's gate, the components eligible), and reading the facts of every observable in scope instead would read the whole root's on a start, a new pass or a mode change. It runs with a generic plan, set for that statement alone and the transaction's mode given back after (*A generic plan for the declarations' facts*, below).
- **B3, the `pre` rules' part** (`hooks::head_and_nodes`): the root's head, the touched observables with what `load` reads of each, and each one's paths and YARA meta tags (a scalar subquery of `analysis.files` by observable, which `add_files` read apart) in one statement, a row an observable joined to the head. `slice` reads its observables around (`add_nodes`) with the same statement, and `load` reads its head with it too, so the head's text is written once. The touched observables are read before the head says whether a part serves: a landing whose part is given up for the whole tree reads what it touched once more than it needed, bounded by what it touched. Joining them only where the head's counts let the part serve was tried after the review (round 51) and dropped (round 52): in the `LEFT JOIN`'s `ON` clause the condition filtered the observables after reading them (`EXPLAIN`: 150 read, then removed), so it saved nothing. The logs had the largest refused read at 0.76 ms, 8 of 2,344 parts given up on `many_hosts.pcap`, 3 ms in all.

**The plans.** `tools/task-cost/merged-reads.sql` explains HEAD's statements and the change's on a scratch database of the dev stack's PostgreSQL 19.0, migrated: five analyzed roots of 2,000 observables, then a root of 20,000 observables, every tenth a file with a path, each with two done tasks, two results, an addition, a relationship and a directive's source, before the statistics hold it (stale) and after (fresh), with a custom plan and a generic one forced. The scoped reads are of the root's last 20 observables in id order. Shared buffers hit, then ms (`EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)`, one run; HEAD's are its statements summed):

| | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| B1 scoped: HEAD's three | 21,014; 7.4 | 2,317; 11.0 | 14; 0.07 | 1,627; 7.6 |
| B1 scoped: the change | 21,011; 6.4 | 2,317; 9.7 | 14; 0.07 | 1,627; 7.3 |
| B1 the whole root: HEAD's three | 2,362; 9.1 | 2,317; 11.5 | 3,055; 7.9 | 1,627; 8.4 |
| B1 the whole root: the change | 2,361; 10.4 | 2,317; 11.9 | 2,907; 7.6 | 1,627; 8.1 |
| B1 the whole root as JSON, not taken | 2,365; 61.8 | 2,317; 61.8 | 3,055; 53.1 | 1,627; 52.5 |
| B2: HEAD's seven | 22,367; 5.4 | 112; 0.34 | 73; 0.25 | 111; 0.42 |
| B2: the change | 20,598; 5.7 | 354; 0.39 | 322; 0.31 | 353; 0.38 |
| B3: HEAD's three | 20,458; 3.7 | 252; 0.26 | 252; 0.28 | 252; 0.23 |
| B3: the change | 20,496; 3.6 | 290; 0.23 | 290; 0.20 | 290; 0.21 |

Every plan of the change reads each observable's facts by its key, so none reads more a row as the root grows; `root_plans.rs`'s scaling tests check that below. B2 reads about three times HEAD's buffers on a fresh root, the lookups of 20 observables one at a time where HEAD's `= ANY($2)` scans read neighbouring keys once each, in about the same time; B3 reads 38 more, the files' lookups. The stale custom plans' 20,000 buffers are not the change's: HEAD's scoped reads of the observables, by `root_id = $1 AND id = ANY($2)`, scan the root by `observables_one_per_value` on `root_id` alone and filter the ids when the root is estimated at one row, once a statement (`Rows Removed by Filter: 19980`), and the merged statements keep that scan as it was. It is one pass over the root's observables a statement, not one a row; it is #37's estimate, and for B1 #38's shape too, and it isn't changed here (#38 split B1 into scoped and unscoped statements later; *Scoped and unscoped eligibility reads (#38)*).

**The runs.** As step 4's, with `daae1907`'s `instrumentation.patch` and `pool-instrumentation.patch`, which applied to both trees unchanged; HEAD was built from a worktree of `daae1907` in a target directory of its own. Three fresh stacks, HEAD, the change, HEAD, each with a warm-up and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`; on the first HEAD stack and the change's, one logged run of each for the counts. One of the change's three runs with the eight samples was slower in every class's tail (a lookup's claim to its end answered 285 ms at the 99th percentile, against 55 and 57 ms in its other two runs and 69 and 72 ms over each HEAD set's three runs), which wasn't explained; so a fourth fresh stack ran the change again (`change2`), and both of the change's sets are given. Every other kept run had every sample and every task done: 1,103 to 1,127 tasks with the eight samples, 1,689 on `many_hosts.pcap`.

```sh
# step 3's collect(), with target/prebuilt-b13-$2 and the labels b13-$1-j8 and b13-$1-big
collect head-a head; collect change change; collect head-b head; collect change2 change
# on head-a's and change's stacks, one logged run of each, as *How the statements were found* says
tools/task-cost/lock-statements target/task-cost/b13-change-big-trace target/task-cost/b13-head-a-j8/pools.json
for set in head-a-j8 change-j8 head-b-j8 change2-j8 head-a-big change-big head-b-big change2-big; do
  tools/task-cost/measure --label b13-$set --analyze --pools-from b13-head-a-j8 --tail pcap_http pcap_files
done
```

**Statements under the lock**, from the logged runs, mean an end (median):

| | Eight at once: HEAD | the change | `many_hosts.pcap`: HEAD | the change |
|---|---|---|---|---|
| Lookup, with a result | 15.7 (15) | 6.6 (6) | 15.4 (15) | 6.4 (6) |
| Parser, with a result | 21.2 (18) | 12.1 (9) | 19.0 (18) | 10.0 (9) |
| Parser, declined | 6.1 (2) | 4.1 (2) | 4.2 (2) | 2.8 (2) |
| The core's own landings | 21.7 (20) | 12.9 (11) | 41.5 (20), at most 628 | 32.6 (11), at most 621 |
| Every end of a run, summed | 15,189 | 7,960 (−48%) | 22,278 | 11,373 (−49%) |

A lookup's landing now sends its end with its result, the root's counts, the `pre` rules' part, eligibility's read, the declarations' facts and the completion check. The merged statements execute in what their parts did (`pg_stat_statements`, means a call over the kept runs, HEAD's first set): on `many_hosts.pcap`, B1 0.216 ms against 0.145, 0.064 and 0.019; B2 0.135 ms against 0.044, 0.027, 0.016, 0.016 and 0.009 and two below the 60 statements listed; B3 0.063 ms against 0.041, 0.012 and 0.010. With the eight samples, B1 0.058 against 0.060 summed, B2 0.117 against about 0.13, B3 0.082 against about 0.075. The logged runs' execution under the lock, summed, was 757 ms with HEAD and 767 with the change with the eight samples, 1,501 and 1,599 on `many_hosts.pcap`. What the change saves is the round trips and the core's turns between them. These figures are execution alone: these collections didn't count planning, which `pg_stat_statements` leaves out unless `track_planning` is on, and which a custom plan pays at every call. The merged statements plan dearer than their parts (*A generic plan for the declarations' facts* counts it): with a custom plan, B2 0.27 to 0.31 ms against 0.29 to 0.31 for HEAD's seven summed, B1 0.11 to 0.19 against 0.07 to 0.11 for its three, B3 0.21 to 0.26 against 0.13 to 0.15 (`merged-reads.sql`'s large root, stale and fresh, the median of 21 plannings each, HEAD's medians summed, over three scratch databases).

**The ends**, median (range of the runs' medians), ms. HEAD's two sets, then the change's two:

| Eight samples at once | HEAD | HEAD again | The change | The change again |
|---|---|---|---|---|
| Lookup (1,809): under the lock, to `COMMIT` | 2.44 (2.42–2.47) | 2.32 (2.28–2.35) | **1.73 (1.63–1.87)** | **1.66 (1.64–1.67)** |
| the root's lock statement | 3.68 (3.59–3.82) | 3.57 (3.22–3.93) | 2.98 (2.52–3.57) | **2.58 (2.48–2.74)** |
| the end handled | 9.84 (9.72–10.03) | 9.51 (9.17–10.18) | **7.88 (7.37–8.97)** | **7.26 (7.05–7.50)** |
| its claim to the end answered | 29.82 (28.31–30.59) | 28.63 (27.91–30.01) | **24.17 (22.14–27.82)** | **22.56 (22.14–23.20)** |
| Parser with a result (483): under the lock | 3.27 (3.21–3.34) | 3.20 (3.16–3.25) | **2.57 (2.34–2.84)** | **2.49 (2.44–2.53)** |
| the end handled | 10.16 (9.11–10.85) | 9.55 (8.95–10.19) | 8.48 (7.71–10.42) | **7.73 (7.54–8.18)** |
| Parser declined (690): under the lock | 0.363 (0.357–0.378) | 0.374 (0.365–0.380) | 0.386 (0.365–0.419) | 0.381 (0.373–0.392) |
| `lock_root_for`'s statement, s a run (`pg_stat_statements`) | 2.77 (2.70–2.89) | 2.65 (2.47–2.81) | 1.99 (1.95–2.62) | **2.00 (1.98–2.00)** |
| `ace compare`'s seconds, each run | 11.9, 11.1, 11.4 | 10.9, 11.1, 11.1 | 11.1, 10.9, 10.4 | 11.6, 10.1, 10.8 |
| Postgres; core CPU-seconds | 3.4, 3.3, 3.2; 2.1, 2.2, 2.1 | 3.2, 3.2, 3.1; 2.1, 2.2, 2.0 | 3.0, 3.5, 3.0; 1.8, 2.3, 1.8 | 3.2, 2.9, 2.9; 2.0, 1.8, 1.8 |

| `many_hosts.pcap` | HEAD | HEAD again | The change | The change again |
|---|---|---|---|---|
| Lookup (3,189): under the lock, to `COMMIT` | 2.22 (2.16–2.45) | 2.13 (2.09–2.16) | 2.17 (2.15–2.21) | 2.17 (2.09–2.27) |
| the root's lock statement | 7.00 (6.45–8.09) | 6.54 (6.36–6.68) | 6.43 (6.37–6.53) | 6.66 (6.16–6.94) |
| its claim to the end answered | 42.52 (40.15–48.33) | 40.34 (39.82–41.21) | 39.97 (39.17–40.61) | 40.60 (38.93–42.11) |
| Parser with a result (792): under the lock | 3.33 (3.04–3.86) | 3.11 (3.06–3.16) | **2.96 (2.88–3.02)** | **2.93 (2.82–3.00)** |
| the end handled | 22.35 (20.78–26.37) | 21.13 (21.01–21.22) | 21.01 (20.60–21.77) | 20.97 (20.41–22.12) |
| Parser declined (774): under the lock | 0.613 (0.521–0.694) | 0.527 (0.516–0.537) | 0.530 (0.493–0.565) | 0.575 (0.543–0.609) |
| `lock_root_for`'s statement, s a run | 9.30 (8.97–10.62) | 9.32 (9.07–9.38) | 9.08 (8.88–9.28) | 9.03 (8.80–9.54) |
| `ace compare`'s seconds, each run | 7.1, 6.1, 6.1 | 6.1, 6.1, 6.1 | 6.1, 6.1, 6.1 | 6.6, 6.1, 6.3 |
| Postgres; core CPU-seconds | 5.2, 4.4, 4.4; 3.1, 2.6, 2.6 | 4.5, 4.4, 4.3; 2.6, 2.5, 2.5 | 4.8, 4.8, 4.7; 2.3, 2.3, 2.2 | 4.7, 4.8, 5.0; 2.2, 2.3, 2.3 |

In bold, the medians whose runs' range lies below both HEAD sets' ranges, and the run's figure whose every run lies below every run of HEAD's.

- **With the eight samples** a lookup's hold fell by 0.6 to 0.8 ms, about what 9 statements fewer at 0.09 ms each would save, and a parser task with a result's by 0.6 to 0.8 ms; the wait for the lock and the end handled fell with them, and a lookup's claim to its end answered by 4 to 7 ms. A declined end sends what it sent and holds the lock as long. The tails of the change's second set were below HEAD's (a lookup's claim to its end answered 57.2 / 72.0 ms at the 99th percentile and the maximum, against 68.7 / 91.4 and 71.7 / 81.4); its first set's tails are its slow run's, above. The run's wall time didn't move beyond the spread.
- **On `many_hosts.pcap`** the statements fell as much, but only a parser task with a result's hold fell beyond HEAD's spread, and a lookup's didn't move. The merged statements execute in what their parts did, so the hold was expected to fall by about the round trips saved; on this root it didn't, because B2's custom plan was made at each call, 0.36 ms under the lock, about what the round trips saved. The tails (`--tail`) and `pcap_http`'s and `pcap_files`' landings held the lock as long as at HEAD. Postgres used 4.7 to 5.0 CPU-seconds a run against 4.3 to 4.5 in HEAD's runs but one (5.2), and the core 2.2 to 2.3 against 2.5 to 3.1; the wall time was 6.1 s in HEAD's runs but one and in four of the change's six. Postgres's extra CPU is planning, which these collections didn't count. With planning counted (`track_planning`), the change as measured here made B2's custom plan at every one of its 1,224 calls a run on `many_hosts.pcap`, 0.36 ms each, about 440 ms a run, and the run's planning summed over every statement was 728 to 775 ms against HEAD's 342 to 475; on the eight samples the plan cache had chosen a generic plan for B2 and B3 after their first calls on each connection, and the planning matched HEAD's. The review's logged runs had B2's binds at 0.50 ms a call on `many_hosts.pcap`, the same cost seen through the statement log.

**The tests.** `make test` ran 3,083 tests, all passed (38 skipped), with the review's fixes and the generic plan. `end_statements::a_landing_that_adds_nothing_sends_only_what_changes_or_decides_something` now expects 4 statements under the lock, eligibility's read one; it failed at HEAD (6). `a_landing_reads_the_pre_rules_part_and_the_declarations_facts_in_a_statement_each` lands two FQDNs with a `pre` rule in the mode and rdap_analyzer declaring on the modules that added an observable, a directive's sources and ace3's file_type result, and checks one statement for the part (head, observables, files) and one for the facts; it failed at HEAD (3 and 6 of the statements it looks for; HEAD's seventh, the results' details, isn't among them). In `root_plans.rs`: `the_lookups_answer_as_the_joins_did` compares eligibility's read with HEAD's three statements over 40 generated roots, whole and for some observables, on a new pass and not, row for row (the roots now vary each observable's directives, exclusions, limits and `type_result`, and mark some tasks declined); `the_declarations_facts_are_what_they_were` compares `takes::held` with HEAD's code, its statements run by hand, over 30 roots whose files have up to three paths (one analyzed, at depths, with valid and invalid YARA meta tags and roles), sizes and types with and without tests and the JavaScript check, relationships, directive sources (unrecorded ones and one directive from two sources), additions by up to three modules and results with details, for three sets of needs, every observable, some, each of five alone and an id the root doesn't hold, by their `Debug` text; `a_parts_observables_are_the_whole_trees` compares the observables `head_and_nodes` reads with the nodes `load` makes of them over the same roots (with tags, display types and values, times, `ignored` and a modifier's matched rules), through `hooks::nodes_read_both_ways`, which the `testing` feature exports. `the_rerun_read_reads_the_same_rows_however_many_observables_the_root_has` now counts eligibility's read of a whole root the statistics don't hold, with a custom plan and a generic one: the root's 1,000 more observables are read once each, as the observables' read read them, and nothing more for each task (1,000 rows more, where the join before #30 read 20,000 more). `the_declarations_facts_read_the_same_rows_however_large_the_root` does the same for the facts of 20 observables beside 1,000 more with every fact, a fourth of each set files with two paths, their bytes stored and typed and `type_result` set, so the files' `LATERAL`, `store.objects`, `store.file_types` and ace3's file_type result all read rows, and it checks a file's path, size, type and file_type result came back; under the generic plan B2 now runs with it reads the same rows of every table on both roots (it allowed one pass over the root's observables under a custom plan before). The store holds 5,000 other files, analyzed, as a running database's does: with a store the statistics see as nearly empty, the planner read the whole pool of `store.objects` once a statement, under a custom plan and a generic one alike, HEAD's statement too. `eligibility::sliced`'s `grow` gives the root as many files with two paths each as it adds fqdns, outside the walks the tests take, so `a_landings_pre_rules_read_the_same_rows_however_large_the_root` counts B3's files subquery as the root grows. `the_declarations_facts_are_read_with_a_generic_plan` checks, by `pg_prepared_statements`, that three calls on a connection whose transaction asks for custom plans use the generic plan, and that the transaction's mode is given back. #22's part-against-whole tests (`eligibility::sliced`) and the `end_rows` and `enqueue_batch` fixtures pass unchanged.

Each merged read was shown to fail a test under a mutant, made and undone. After the review (round 51): B2's files read by root alone (`observable_id + 0 = o.id`, which an index can't serve by observable) failed the declarations' scaling test (352 rows against 10,351), as B3's did the pre rules' (24 against 6,022), which passed with `grow` making no files; and `takes::held` left on the plan cache's own choice, or not giving the mode back, each failed `the_declarations_facts_are_read_with_a_generic_plan`. Before: B1's scope dropped from the tasks' branch failed the equivalence test; its `declined` and `rerun` swapped failed 11 tests (eligibility's reruns and audit, `end_rows` and five `enqueue_batch` fixtures); its `exclude_modules` and `limit_modules` swapped failed 4; the observables left in reverse id order failed 13 (`enqueue_batch`'s order of queued tasks among them). B2's `module = ANY` dropped from the results' subquery, `source <> 'unrecorded'` dropped, `is_pe_file` read from `is_zip_file` and the modules that added an observable in reverse order each failed `the_declarations_facts_are_what_they_were` (the last survived until the generated roots had observables added by more than one module, which they have now). B3's `state = 'done'` dropped from the tasks with no result, the paths ordered without `analyzed DESC`, and `display_type` and `display_value` swapped each failed `a_parts_observables_are_the_whole_trees` alone: #22's tests passed under all three: their roots don't exercise those fields. `make e2e PREBUILT=1 ARGS="--only compare"` on the change (not instrumented): 474 samples compared, none failed, 8,294 differences, 0 unexplained. Again with the review's fixes and B2's generic plan: 474 compared, none failed, 8,291 differences, 0 unexplained.

**What these numbers include.** As step 4's: the instrumented builds with both patches' stamps and the pool's 5 ms log, `pg_stat_statements` loaded, each stack's collections on top of each other, and one logged run of each build for the counts. The plans table is from one scratch database, each statement explained once. Not measured: a module the analysis cache keeps, 4 slots, production-sized roots, the core's pool above 5, and a declaration that reads directive sources or how files came into the root in the stack (the harness's declarations read neither).

### A generic plan for the declarations' facts (B2)

Measured 2026-12-03, ace-rs at `daae1907` (HEAD) and that commit with B1 to B3 and the review's fixes (round 51), on the same machine and setup, PostgreSQL 19.0, the core's pool at 5. The owner asked for B2 to be measured under a forced generic plan before the commit.

**The short answer.** B2 now runs with a generic plan. A custom plan for it costs about 0.3 ms to make, more than the statement takes to run, and the plan cache made one at every call on `many_hosts.pcap`. Forced generic there, planning fell from 728 to 775 ms a run to 305 to 315 (HEAD 342 to 475), and a lookup's hold from 1.98 to 1.64 ms and its lock statement from 6.20 to 5.29 ms, beyond the custom plan's spread and HEAD's; Postgres used 3.7 to 3.8 CPU-seconds a run against 4.2 to 4.4 with the custom plan and 3.8 to 4.4 in HEAD's six runs, and the run took 5.3 to 5.6 s against 5.6 to 6.1 and 5.8 to 6.6, at or below every other run. On a large root the statistics don't hold, the statement took 0.27 to 0.29 ms against 3.6 to 4.2, since the custom plan scans the root's observables there (#37) and the generic one reads each by its key. With the eight samples the plan cache had already chosen a generic plan for B2 after its first calls, so forcing it only adds the two statements that set the mode and give it back: the medians there are a little higher (a lookup's hold 1.73 ms against 1.61), within the runs' spread. B3, forced generic as well, was worse on both collections, and at that commit B1's generic plan read the whole root for a scoped read, so both kept the plan cache's own choice (#38 later split B1 so a scoped generic plan uses the observable list; *Scoped and unscoped eligibility reads (#38)*).

**The change.** `takes::held` sets `plan_cache_mode = force_generic_plan` with `set_config(…, true)` in one statement that also reads the mode before, runs its statement, and sets the mode back in another, so no other statement of the transaction changes plan. Two statements more under the lock, for each landing that reads the declarations' facts: a lookup's landing sends 8 where step 5 to 7 left 6 (`pg_stat_statements`: as many calls of each `set_config` statement as of B2, 1,224 a run on `many_hosts.pcap`). The generic plan is made once a connection and kept until a table's statistics change.

**The plans.** `merged-reads.sql` now times each statement too: the median of 21 runs of `EXPLAIN (ANALYZE, SUMMARY)` under each mode, planning (the plan cache's: a custom plan made, or the generic one taken) and execution, on three scratch databases, each filled and explained once. The root now has its files' bytes stored and typed. ms, the range of the three databases' medians; HEAD's are its statements' medians summed:

| Planning + execution, ms | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| B2: HEAD's seven | 0.29 + 3.52 to 3.57 | 0.01 + 0.18 to 0.19 | 0.30 + 0.18 to 0.19 | 0.01 + 0.17 to 0.19 |
| B2: the change | 0.27 to 0.31 + 3.35 to 3.88 | 0.004 + 0.26 to 0.29 | 0.28 to 0.29 + 0.41 | 0.004 + 0.28 to 0.32 |
| B3: HEAD's three | 0.14 to 0.15 + 3.44 to 3.63 | 0.005 + 0.11 | 0.13 + 0.12 to 0.13 | 0.006 + 0.11 to 0.12 |
| B3: the change | 0.24 to 0.26 + 3.68 to 3.83 | 0.004 + 0.14 to 0.15 | 0.21 + 0.17 | 0.004 + 0.23 to 0.24 |
| B1 scoped: the change | 0.15 to 0.19 + 5.6 to 6.0 | 0.01 + 9.3 to 10.4 | 0.11 to 0.12 + 0.05 | 0.004 + 7.1 to 8.4 |

The generic plans of B2 and B3 read the buffers their custom plans read on the fresh root (396 and 293) and those of the fresh root on the stale one, where the custom plans read about 22,000. At that commit, B1's generic plan read the root whole for a scoped read (1,900 buffers fresh against 17), so its custom plan stayed until #38 split the scoped and unscoped statements.

**The runs.** One instrumented build of the change, with a switch for the measurement alone (`ACE_RS_TASKCOST_PLAN`: `custom`, `held`, or `held,part` for B3 too, read at each call and passed to the core through a copy of compose.yaml, as #31's were), and HEAD's instrumented build from step 5 to 7 (`target/prebuilt-b13-head`). Five fresh stacks, HEAD, the change with the plan cache's own choice, B2 generic, B2 and B3 generic, HEAD, each with a warm-up and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`, which now counts planning (`track_planning`). Every kept run had every sample and every task done: 1,104 to 1,127 tasks with the eight samples, 1,689 on `many_hosts.pcap`.

```sh
git apply tools/task-cost/instrumentation.patch tools/task-cost/pool-instrumentation.patch
make prebuilt && cp -a target/prebuilt target/prebuilt-gp-change      # with the switch in the tree
git apply -R tools/task-cost/pool-instrumentation.patch tools/task-cost/instrumentation.patch
# compose.taskcost.yaml: compose.yaml with ACE_RS_TASKCOST_PLAN: ${ACE_RS_TASKCOST_PLAN:-} in the ace service
export ACE_RS_E2E_COMPOSE=compose.taskcost.yaml
collect() {   # $1 the set, $2 the build, $3 the plan
  docker compose -p ace-rs-e2e -f compose.taskcost.yaml --profile e2e down -v
  rm -rf target/prebuilt && cp -a target/prebuilt-$2 target/prebuilt
  ACE_RS_TASKCOST_PLAN=$3 ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  ACE_RS_TASKCOST_PLAN=$3 tools/task-cost/measure --label gp-$1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  ACE_RS_TASKCOST_PLAN=$3 tools/task-cost/measure --label gp-$1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
}
collect head-a b13-head custom; collect custom gp-change custom; collect held gp-change held
collect heldpart gp-change held,part; collect head-b b13-head custom
for set in head-a custom held heldpart head-b; do
  tools/task-cost/measure --label gp-$set-big --analyze --pools-from b13-head-a-j8   # and -j8
done
```

| `many_hosts.pcap` | HEAD | Custom (the cache's choice) | B2 generic | B2 and B3 generic | HEAD again |
|---|---|---|---|---|---|
| `ace compare`'s seconds | 6.1, 6.1, 5.8 | 6.1, 5.6, 5.8 | 5.3, 5.6, 5.6 | 5.6, 5.8, 5.6 | 6.6, 5.8, 5.8 |
| Postgres CPU-seconds | 4.1, 4.0, 3.9 | 4.4, 4.2, 4.2 | 3.7, 3.7, 3.8 | 3.8, 4.0, 3.7 | 4.4, 3.8, 3.9 |
| The core's CPU-seconds | 2.5, 2.6, 2.5 | 2.2, 2.1, 2.2 | 2.2, 2.2, 2.4 | 2.3, 2.5, 2.3 | 2.8, 2.5, 2.5 |
| Planning, every statement, ms a run | 474, 475, 461 | 775, 728, 746 | **305, 315, 312** | 319, 329, 309 | 421, 353, 342 |
| B2: plannings a run, ms each; execution, ms | (seven statements) | 1,224, 0.363; 0.135 | none; 0.094 | none; 0.095 | (seven statements) |
| Lookup: under the lock, to `COMMIT` | 2.05 (2.00–2.08) | 1.98 (1.90–2.11) | **1.64 (1.63–1.66)** | 1.78 (1.72–1.84) | 1.97 (1.85–2.20) |
| the root's lock statement | 6.39 (6.13–6.69) | 6.20 (6.10–6.41) | **5.29 (5.28–5.29)** | 5.50 (5.32–5.67) | 6.45 (5.95–7.16) |
| Parser with a result: under the lock | 3.12 (3.05–3.22) | 2.84 (2.78–2.90) | **2.59 (2.55–2.62)** | 2.76 (2.64–2.82) | 3.10 (3.01–3.27) |
| the root's lock statement | 7.26 (7.07–7.96) | 6.66 (6.50–6.91) | **5.83 (5.64–6.21)** | 6.21 (5.63–6.62) | 7.37 (6.87–8.41) |
| Parser declined: under the lock | 0.345 (0.330–0.353) | 0.328 (0.319–0.336) | 0.331 (0.304–0.351) | 0.338 (0.330–0.342) | 0.347 (0.327–0.368) |

| Eight samples at once | HEAD | Custom (the cache's choice) | B2 generic | B2 and B3 generic | HEAD again |
|---|---|---|---|---|---|
| `ace compare`'s seconds | 12.1, 11.6, 11.9 | 10.4, 11.3, 10.1 | 9.9, 10.6, 10.6 | 10.8, 10.3, 11.1 | 11.1, 11.1, 9.3 |
| Postgres CPU-seconds | 3.1, 3.5, 3.1 | 2.9, 3.0, 3.1 | 2.8, 3.0, 3.0 | 2.9, 3.0, 3.5 | 3.0, 3.3, 3.1 |
| The core's CPU-seconds | 2.1, 2.4, 2.1 | 1.9, 1.9, 1.9 | 1.8, 1.8, 1.9 | 1.9, 1.9, 2.2 | 2.0, 2.2, 2.0 |
| Planning, every statement, ms a run | 187, 377, 340 | 133, 340, 335 | 126, 346, 339 | 130, 332, 374 | 152, 378, 347 |
| Lookup: under the lock, to `COMMIT` | 2.31 (2.13–2.61) | 1.61 (1.44–1.70) | 1.73 (1.56–1.82) | 1.90 (1.67–2.18) | 2.18 (2.03–2.33) |
| the root's lock statement | 3.73 (3.25–4.37) | 2.66 (2.24–3.12) | 2.90 (2.55–3.20) | 3.08 (2.87–3.54) | 3.33 (2.97–3.61) |
| Parser with a result: under the lock | 3.26 (2.97–3.79) | 2.39 (2.10–2.58) | 2.53 (2.20–2.73) | 2.80 (2.47–3.10) | 3.18 (2.70–3.40) |
| Parser declined: under the lock | 0.383 (0.349–0.425) | 0.376 (0.350–0.399) | 0.352 (0.337–0.365) | 0.377 (0.346–0.413) | 0.377 (0.344–0.401) |

Medians in ms (range of the runs' medians). In bold, B2 generic's medians whose runs' range lies below the custom set's and both HEAD sets', and its planning, whose every run is below every run of theirs.

- **On `many_hosts.pcap`** the plan cache made B2's custom plan at each of its 1,224 calls a run, 0.36 ms each, about 440 ms of planning a run; B3 and B1 took a generic and a custom plan as before. Forced generic, B2 made no plan in the kept runs and executed in 0.094 ms against 0.135. The hold and the wait for the lock fell for every class with a result, beyond the spread, and Postgres's CPU with them.
- **With the eight samples** the plan cache chose B2's and B3's generic plans itself on each of the core's five connections (five plannings of each in the first kept run, none after), so forcing B2's plan changed no plan and added the two statements, about 0.1 ms of a lookup's hold at the median, within the spread; Postgres's and the core's CPU didn't move. Which plan the cache picks depends on each connection's first calls and the statistics then: on `many_hosts.pcap` it kept B2's custom plan, on the eight samples it didn't.
- **B3 generic too** was worse than B2 alone on both collections (a lookup's hold 1.78 against 1.64 ms, and 1.90 against 1.73), since the plan cache had already chosen B3's generic plan in both and forcing it added only two statements more. So B3 keeps the cache's choice. Its custom plan on a new large root costs what B2's did (3.9 to 4.1 ms stale against 0.15 generic, above), for the first calls on a connection, until the cache turns to the generic plan; that is #37's estimate, left to #37.

**Counted from now on.** `measure --statements` turns on `pg_stat_statements.track_planning` and keeps each statement's plannings and planning time; `--analyze` gives each run's planning and execution summed over every statement, and each statement's mean planning beside its mean execution. Before this, every `pg_stat_statements` figure in this document was execution alone.

**What these numbers include.** As step 4's: the instrumented builds, `pg_stat_statements` loaded (and now its planning counted), each stack's collections on top of each other, the eight samples first, so `many_hosts.pcap` ran on connections whose plan cache the eight samples had warmed. The change's three sets are one build; its switch reads an environment variable at each call, in every set. That build also had B3's gate on the head's counts, dropped since (it read the same rows: B3, above). One stack a set. The plans table is from three scratch databases, timed under `EXPLAIN ANALYZE`, whose instrumentation slows execution; planning isn't instrumented.

### Eligibility decides, then writes (#44)

Measured 2026-12-03, ace-rs at `d8d6a8d2` (HEAD) and that commit with #44, uninstrumented release builds, PostgreSQL 19.0, the core's pool at 5.

**The short answer.** On `many_hosts.pcap` the change sends the same statements as HEAD: 114 `INSERT queue.tasks` a run in every run of both builds, and 31,553 to 31,873 statements a run in all against HEAD's 31,557 to 31,866. Its runs took 5.1 to 6.6 s, median 5.7, against HEAD's 5.1 to 6.1, median 5.6, over 12 runs of the change and 15 of HEAD. Three of the change's runs (6.3, 6.4 and 6.6 s, each in a different set) are above every HEAD run, and its other nine are within HEAD's range. With the same statements sent, that tail isn't explained. The harness runs no module with an automation limit, nothing audited and no requeue in a landing, so no batch of new tasks was ever split there, and the change has nothing to save on it: where one is split, a landing sends one `INSERT` fewer for each split (`end_statements.rs`, `a_landing_queues_its_tasks_in_one_statement_around_a_limits_count_and_a_mark`: 21 statements under the lock with two `INSERT`s at HEAD, 20 with one).

**The change.** Eligibility reads the root once under its lock, decides every task over that read, and sends the writes together at the end (`orchestrator::Writes`): new tasks, requeues, audit marks and the automation limit's records. The flushes before a limit's first count, a requeue and an audit mark are gone. A limit's first count adds, in memory, the tasks decided before it that the database would count once written (`limits::Counts::decided`). The analysis cache's lookups still come after the writes and stay interleaved, each decided and written in turn: a hit's landing runs eligibility again over the root, and the next lookup's limit count reads what that wrote. They never used the batched inserts.

**The runs.** `make prebuilt` of HEAD (the change stashed) and of the change, each copied aside. Nine fresh stacks, alternating HEAD and the change, starting and ending with HEAD; on each a warm-up and three kept runs of `many_hosts.pcap` at `--slots 8`, with `--statements`. Every kept run had all 1,689 tasks done.

```sh
collect() {   # $1 the set, $2 the build
  docker compose -p ace-rs-e2e -f compose.yaml --profile e2e down -v
  rm -rf target/prebuilt && cp -a target/prebuilt-i44-$2 target/prebuilt
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label i44-$1-big --runs 3 --build --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
}
collect head-a head; collect change change; collect head-b head; collect change2 change; collect head-c head
collect change3 change; collect head-d head; collect change4 change; collect head-e head
```

| `many_hosts.pcap`, 8 slots, in order | `ace compare`'s seconds | run_seconds a task, median (range of the runs') |
|---|---|---|
| HEAD | 5.3, 5.9, 5.8 | 25.5 (23.0–27.3) |
| the change | 6.4, 5.8, 5.8 | 26.7 (25.5–27.3) |
| HEAD | 5.6, 5.6, 5.6 | 26.2 (26.0–26.8) |
| the change | 5.1, 5.8, 5.6 | 24.4 (21.8–26.4) |
| HEAD | 5.1, 5.6, 5.6 | 24.5 (21.8–26.4) |
| the change | 5.3, 6.3, 5.6 | 26.9 (23.1–28.4) |
| HEAD | 6.1, 5.8, 5.6 | 26.8 (26.7–27.7) |
| the change | 5.3, 6.6, 5.6 | 25.6 (23.1–30.0) |
| HEAD | 5.3, 5.8, 5.8 | 26.5 (23.1–27.5) |

The last two sets of the change are a build with the review's fix for audited marks (round 56), which this sample never reaches.

**What these numbers include.** `ace compare`'s wall time, in steps of about 0.3 s, and `pg_stat_statements` loaded in every run. Uninstrumented builds, so no stage of an end is split, and the numbers aren't comparable with B2's instrumented 5.3 to 5.6 s. Not measured: a run with limits, audited declarations or requeues, where the change sends fewer statements, the eight samples at once, and 4 slots.

### What a result adds, in one statement (C3)

Measured 2026-12-03, ace-rs at `de0c77b6` (HEAD, steps 1 to 7 and #44) and that commit with C3, on the same machine and setup, PostgreSQL 19.0, the core's pool at 5.

**The short answer.** A landing that adds observables or files now writes them in one statement, where it sent two to five for each: their upserts, relationships, directives' sources, files' paths and additions. The statements under the lock a run fell by about 6% with the eight samples and 8% on `many_hosts.pcap`, twice what the plan's ranking estimated for one statement an observable. The landings that add many hold the lock for less: on `many_hosts.pcap` `pcap_http`'s from 36 to 51 ms in HEAD's six runs to 25 to 30 ms, and `pcap_files`' from 79 to 96 ms to 55 to 61. The ends queued behind them waited less: a lookup's longest wait in the root's lock statement fell from 100 and 101 ms to 66 and 68, its claim to its end answered fell at the 99th percentile from 119 and 112 ms to 89 and 86, and a parser task with a result's end handled from 114 and 107 ms to 73 at the 99th percentile. No median moved beyond the spread, with either collection, and neither did any run's wall time or CPU: most landings add none to a few observables. With the eight samples at once nothing moved beyond the spread, the tails included.

**The change.** `tree::add_from_result` writes what a result adds, the observables it lists and then its files, in the order it lists them, as one statement of data-modifying CTEs over `unnest(…) WITH ORDINALITY`: the observables' upsert (`upsert_observable_at`'s), their relationships (`add_relationships`'), their directives' sources (`record_directive_sources`'), the files' paths (`add_file_at`'s) and the additions (`add_result_addition`'s, with `has_addition`'s check for a replaced result folded in, as a `NOT EXISTS` with the flag inside it, which plans as an anti-join that reads the result's earlier additions once, not once an addition). The lists each observable has (tags, directives, excluded and limited modules, YARA meta, relationships) go as a `jsonb` a row, which `jsonb_to_record` turns back into `text[]`; the scalars, the time among them, are bound as arrays, so a time keeps the precision sqlx binds. `apply_stored` calls it once where it sent the writes for each observable and file in turn, and `has_addition` is gone. It builds each addition together with the detections it carries and splits them into two lists after, so the detections it records after the statement can't be paired with another observable's addition. What it keeps:

- *Ids and order.* The upsert and the additions insert `ORDER BY` the given order, so each observable takes its id, and each addition its id, in the order the statements took them one by one (`result_additions.id` keeps the order a result listed them in, which ace3's email body rule reads).
- *An observable listed twice.* `INSERT … ON CONFLICT DO UPDATE` can't touch one row twice in a statement, and a file at two paths is listed twice. The additions are split into statements at the first observable named again, so each sees what the one before wrote, as the one-at-a-time statements did; the check for a replaced result's addition reads none the same statement writes, because no statement names an observable twice. A result that names nothing twice is one statement.
- *Triggers.* `observables_count_change` is a `BEFORE UPDATE` row trigger on the upsert, as before. `relationships_count_change` is an `AFTER` row trigger whose update of the observable's change count now runs at the statement's end instead of before the next observable's upsert; it touches only `changes`, which no later write of the statement reads or sets. The foreign keys are checked at the statement's end, after every row it inserts.
- *Per observable or per result.* Per result was chosen: per observable would have folded each observable's writes into one statement and kept one round trip an observable (the plan's 285 and 574 a run), where per result sends one for a whole result. Both keep the ids, the order and what eligibility reads, which comes after, under the same lock.

What is still sent one at a time, and why: the analyzed observable's own additions, the redirection's and `others`' (each reads the observable it names first), the detections, and the `pre` rules' writes.

**The runs.** As step 4's: each build with `de0c77b6`'s `instrumentation.patch` and `pool-instrumentation.patch`, which applied to both trees unchanged; HEAD built from a worktree of `de0c77b6` in a target directory of its own. Four fresh stacks, HEAD, the change, HEAD, the change, each with a warm-up and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`; on the first HEAD stack and the first of the change's, one logged run of each for the counts. Every kept run had every sample and every task done: 1,115 to 1,126 tasks with the eight samples, 1,689 on `many_hosts.pcap`.

```sh
# step 3's collect(), with target/prebuilt-c3-$2 and the labels c3-$1-j8 and c3-$1-big
collect head-a head; collect change change; collect head-b head; collect change2 change
# on head-a's and change's stacks, one logged run of each, as *How the statements were found* says
tools/task-cost/lock-statements target/task-cost/c3-change-big-trace target/task-cost/c3-head-a-j8/pools.json
for set in head-a-j8 change-j8 head-b-j8 change2-j8 head-a-big change-big head-b-big change2-big; do
  tools/task-cost/measure --label c3-$set --analyze --pools-from c3-head-a-j8 --tail pcap_http pcap_files
done
```

**Statements under the lock**, from the logged runs, mean an end (median, most). A run's sum is the classes' ends times their rounded means:

| | Eight at once: HEAD | the change | `many_hosts.pcap`: HEAD | the change |
|---|---|---|---|---|
| Lookup, with a result | 8.6 (8, 13) | 8.6 (8, 12) | 8.4 (8, 11) | 8.4 (8, 11) |
| Parser, with a result | 14.1 (11, 90) | 12.2 (11, 53) | 12.0 (11, 20) | 10.8 (11, 15) |
| The core's own landings | 14.9 (13, 30) | 12.3 (10, 30) | 34.6 (13, 623) | 20.4 (10, 318) |
| Every end of a run, summed | about 9,580 | about 9,020 (−6%) | about 13,820 | about 12,690 (−8%) |

A declined end, a delay and a failure send what they sent. The statement executes in about what the statements it replaces did (`pg_stat_statements`, the kept runs' medians): on `many_hosts.pcap` 162 calls, 59.5 ms a run, against HEAD's 573 upserts, 572 additions and 200 relationships, 75.6 ms with the paths and sources not counted; with the eight samples 132 calls, 40.1 ms, against 306 upserts and 298 additions, 38.7 ms. Its mean, 0.30 to 0.37 ms a call, is a result's whole set. What it saves is the round trips and the core's turns.

**The ends**, ms. The landings that add most, each run's (`--tail`):

| `many_hosts.pcap` | HEAD | The change | HEAD again | The change again |
|---|---|---|---|---|
| `pcap_http`'s landing under the lock | 44.2, 50.7, 36.2 | **25.4, 26.3, 29.5** | 43.3, 44.3, 42.3 | **26.5, 27.2, 28.3** |
| its end handled | 63.9, 76.2, 41.0 | 42.9, 38.3, 48.1 | 62.6, 67.4, 53.2 | 34.7, 43.9, 38.8 |
| `pcap_files`' landing under the lock | 96.0, 90.1, 81.1 | **57.0, 55.3, 60.8** | 91.8, 78.9, 87.7 | **59.9, 58.1, 56.1** |
| its end handled | 277.1, 262.5, 239.6 | **200.6, 191.1, 223.6** | 262.0, 246.7, 249.4 | **198.0, 181.3, 202.5** |

Every end of a class over the three kept runs, p99 / max:

| `many_hosts.pcap` | HEAD | The change | HEAD again | The change again |
|---|---|---|---|---|
| Lookup (3,189): the root's lock statement | 17.9 / 99.6 | 17.7 / **66.2** | 16.5 / 101.4 | 14.9 / **68.3** |
| its end handled | 46.6 / 109.5 | 35.9 / **83.1** | 30.4 / 105.9 | 28.0 / **73.6** |
| its claim to the end answered | 118.7 / 145.8 | **89.4 / 113.1** | 112.1 / 140.9 | **85.8 / 110.9** |
| Parser with a result (792): the root's lock statement | 63.7 / 108.3 | **22.2 / 60.6** | 53.0 / 98.8 | **34.8 / 66.5** |
| its end handled | 114.0 / 277.1 | **73.0 / 223.6** | 106.6 / 262.0 | **73.1 / 202.5** |
| its claim to the end answered | 134.1 / 358.7 | **105.0 / 292.9** | 131.3 / 344.3 | **108.1 / 268.7** |

The medians and the runs, median (range of the runs' medians):

| | HEAD | The change | HEAD again | The change again |
|---|---|---|---|---|
| `many_hosts.pcap`: lookup under the lock | 1.70 (1.66–1.73) | 1.72 (1.66–1.81) | 1.64 (1.61–1.67) | 1.65 (1.60–1.67) |
| a lookup's claim to its end answered | 33.2 (32.1–34.5) | 34.6 (33.2–36.9) | 32.2 (31.5–33.0) | 32.9 (31.7–34.0) |
| parser with a result under the lock | 2.65 (2.60–2.68) | 2.74 (2.59–2.91) | 2.59 (2.53–2.66) | 2.65 (2.50–2.81) |
| the root's lock statement, s a run | 10.39, 10.14, 10.50 | 9.89, 10.03, 10.87 | 10.32, 9.89, 9.74 | 9.86, 9.59, 10.07 |
| the ends' handling, s a run | 23.36, 22.67, 23.28 | 22.14, 22.29, 24.78 | 22.75, 22.14, 21.50 | 22.02, 21.13, 22.24 |
| `ace compare`'s seconds | 5.6, 5.6, 5.6 | 5.3, 5.3, 5.8 | 5.6, 5.3, 5.3 | 5.3, 5.8, 5.6 |
| Postgres; core CPU-seconds | 3.8, 3.8, 3.8; 2.3, 2.3, 2.4 | 3.7, 3.8, 4.0; 2.2, 2.2, 2.5 | 3.8, 3.7, 3.7; 2.2, 2.2, 2.3 | 3.7, 3.7, 3.8; 2.2, 2.3, 2.3 |
| Eight at once: lookup under the lock | 1.72 (1.60–1.81) | 1.76 (1.63–1.83) | 1.75 (1.57–1.84) | 1.74 (1.62–1.79) |
| a lookup's claim to its end answered | 22.8 (22.1–23.4) | 23.5 (22.5–25.2) | 24.1 (22.8–24.9) | 23.5 (20.5–24.7) |
| parser with a result under the lock | 2.52 (2.26–2.65) | 2.60 (2.35–2.76) | 2.53 (2.24–2.73) | 2.62 (2.31–2.69) |
| parser with a result under the lock, p99 / max | 19.6 / 39.3 | 14.4 / 17.7 | 18.7 / 20.8 | 17.9 / 23.1 |
| `ace compare`'s seconds | 10.1, 10.9, 11.4 | 10.9, 11.6, 11.4 | 10.4, 10.9, 10.9 | 10.4, 11.1, 10.9 |
| Postgres; core CPU-seconds | 3.0, 3.0, 3.0; 2.0, 1.9, 1.9 | 2.9, 2.9, 2.9; 1.9, 1.9, 1.9 | 2.9, 3.0, 3.1; 1.9, 1.9, 2.0 | 2.9, 3.0, 3.1; 1.9, 1.9, 2.0 |

In bold, the change's figures below both HEAD sets' in both of its sets (for each run's figures, every run of the change below every run of HEAD's).

- **What moved** is the long landings and the ends that queue behind them on one root. `pcap_http` adds 107 observables and `pcap_files` its files, and each sent two or more statements for every one under the lock; now one, or a few where a file has two paths. Their holds fell by about 10 to 40 ms, and the ends waiting on them by about as much at the tail.
- **What didn't** is every median and the run. A lookup's or a parser task's landing adds none to a few observables, so it saves a statement or two, about 0.1 ms, inside the spread. On `many_hosts.pcap` the change's runs took 5.3 to 5.8 s, median 5.45, against HEAD's 5.3 to 5.6, median 5.6, under `ace compare`'s step of about 0.3 s: not a result. With the eight samples, 10.4 to 11.6 s against 10.1 to 11.4. The root's lock statement summed a run and the ends' handling are within HEAD's spread on both collections.

**The tests.** `end_statements::a_landing_writes_what_it_adds_in_a_statement` lands a result that adds two FQDNs, an IP and the first FQDN again, with a directive and a relationship, and checks the statements under the lock: the additions are 2 statements, where `de0c77b6` sent 11, which failed it there; and that the four additions are there in order, the FQDN's tags merged and its change count 2. `a_landing_queues_its_tasks_in_one_statement` now checks that landings adding 3 and 12 FQDNs send the same statements (at `de0c77b6` the 12 sent 18 more, which failed it). `a_results_additions_in_one_statement_write_what_they_wrote_apart` writes the same additions into twin roots, one by `de0c77b6`'s statements one at a time, run by hand, the other by `add_from_result`, and compares every row each writes (observables with their change counts, in id order; relationships; directives' sources; files' paths; additions in id order) and what each upsert returned: new observables and observables in the root, every merged column (an earlier and a later time, a lower and a higher redirection, display type, tags, directives, excluded and limited modules), relationships new and held and listed twice, files at a new path, at a path the root has and at two paths, an FQDN listed twice, and then the same result replaced with four more additions, among them a new FQDN listed twice, whose second statement must see the addition its first wrote, and a file's observable both plain and at a path, whose additions are kept once each. `each_detection_an_added_observable_or_file_carries_lands_on_it` lands a result whose three observables and two files carry their own detections, one carrying none, and checks which observable each detection is on. `end_rows` and `enqueue_batch`'s fixtures pass unchanged. `a_landing_reads_the_pre_rules_part_and_the_declarations_facts_in_a_statement_each` now leaves writes out of its reads, since the new statement names the tables it looks for. Each new test failed under a mutant, applied and reverted with `git apply`: every addition in a statement of its own failed the count test; a later time kept over the stored one (`COALESCE(EXCLUDED.time, o.time)`) failed the twin test; the replaced result's check made always (`$15 OR EXISTS`) failed both, and, in its later `NOT EXISTS` form, the flag inverted (`NOT $15 AND …`) failed the twin test's rows; no split at an observable named again failed both with `ON CONFLICT DO UPDATE command cannot affect row a second time`; and, before the additions and their detections were built together, the detections listed files first failed the detections test, with every added observable's and file's detections on another addition. `make quick` and `make test` each ran 3,104 tests, all passed. `make e2e PREBUILT=1 ARGS="--only compare"` on the change (not instrumented): 474 samples compared, none failed, 8,291 differences, 0 unexplained (8,292 on the round before; every difference either time is explained or the harness's).

**What these numbers include.** As step 4's: the instrumented builds with both patches' stamps and the pool's 5 ms log, `pg_stat_statements` loaded, each stack's collections on top of each other, and one logged run of each build for the counts, whose sums are from rounded means. A tail's maximum is one end. Not measured: a module the analysis cache keeps, 4 slots, production-sized roots, the core's pool above 5, and an uninstrumented build, so the wall times aren't comparable with #44's 5.1 to 6.1 s.

## Core pool size after #32

Measured 2026-12-03, ace-rs at `36a57485` (#32's steps A1 to A8, B1 to B3, C1, C3 and #44), on the same machine and setup, PostgreSQL 19.0.

**The short answer.** The core's pool stays at 5 (`CORE_POOL`). No size from 3 to 10 made a run faster: on `many_hosts.pcap` every size's median was 5.3 s over 9 runs, and with the eight samples at once the medians of 5, 8 and 10 were within 0.25 s of each other, while 3 was 0.51 s slower than 5. #32 shortened what an end does under the root's lock, but it did not change what #41 found: the lock lets one end of a root through at a time, so each connection added to the pool adds one more end waiting in the queue. The time the ends spent in the root's lock statement grew almost in proportion to the pool. On `many_hosts.pcap` it was 4.0 s a run at 3, 9.8 at 5, 19.1 at 8 and 25.1 at 10, and Postgres's CPU rose with it, by 0.5 CPU-seconds a run from 3 to 10. The hold under the lock didn't move with the size. A pool of 3 cut the lock's queue and Postgres's CPU, and the wait moved to the pool instead, with no run faster. Its 0.51 s with the eight samples comes with ranges that overlap almost entirely, so it doesn't show that 3 is slower, and nothing shows that it is faster.

**How it was measured.** The pool's size came from an override read once in `serve.rs`, `ACE_RS_TASKCOST_POOL_MAX` in place of `CORE_POOL`, which was applied for the builds and then taken out. A copy of compose.yaml, `compose.taskcost.yaml`, passed it to the `ace` service alone through `ACE_RS_E2E_COMPOSE`, as in #31. The core logged the size it took, and `printenv` in its container showed it on every stack. There were two builds. The first was an uninstrumented release build, with the override and nothing else, and it gave the wall time, the CPU, `pg_stat_statements` and the sampled lock waits. The second had `instrumentation.patch` and `pool-instrumentation.patch`, whose own override in `Db::connect` reads the same variable, and it gave the end's stages: the wait for a connection, the root's lock statement and the hold under the lock. For the uninstrumented build there were 12 fresh stacks, alternating the sizes in the order 5, 10, 3, 8, 10, 5, 8, 3, 5, 10, 3, 8. Each stack had a warm-up and three kept runs of the eight samples at once and of `many_hosts.pcap`, at `--slots 8`, with `--statements`. The first stack of each size also ran both collections again with `--locks --backends`, under labels of their own, so the samplers didn't load the runs that gave the wall time. The instrumented build had one fresh stack of each size, in the order 5, 10, 3, 8, with the same two collections and `--statements`. Every kept run had every sample and every task done: 1,104 to 1,130 tasks with the eight samples and 1,689 on `many_hosts.pcap`. No run logged an ERROR in the core.

```sh
# the override, applied for the builds, then taken out
#   serve.rs: let core_pool = env ACE_RS_TASKCOST_POOL_MAX, parsed, else CORE_POOL; Db::connect(... .max_connections(core_pool))
make prebuilt; cp -a target/prebuilt target/prebuilt-pool-u
git checkout crates/ace-app/src/serve.rs
git apply tools/task-cost/instrumentation.patch tools/task-cost/pool-instrumentation.patch
make prebuilt; cp -a target/prebuilt target/prebuilt-pool-i
git apply -R tools/task-cost/pool-instrumentation.patch tools/task-cost/instrumentation.patch
# compose.taskcost.yaml: compose.yaml with ACE_RS_TASKCOST_POOL_MAX: ${ACE_RS_TASKCOST_POOL_MAX:-} in the ace service
export ACE_RS_E2E_COMPOSE=compose.taskcost.yaml
collect() {   # $1 the set, $2 the build (u or i), $3 the pool, $4 lk for the sampled collections
  export ACE_RS_TASKCOST_POOL_MAX=$3
  docker compose -p ace-rs-e2e -f compose.taskcost.yaml --profile e2e down -v
  rm -rf target/prebuilt && cp -a target/prebuilt-pool-$2 target/prebuilt
  ACE_RS_PREBUILT=target/prebuilt tests/e2e/run --only none --keep
  tools/task-cost/measure --label p-$1-j8 --runs 3 --build --slots 8 --jobs 8 --statements
  tools/task-cost/measure --label p-$1-big --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --statements
  if [[ $4 == lk ]]; then
    tools/task-cost/measure --label p-$1-j8-lk --runs 3 --slots 8 --jobs 8 --locks --backends
    tools/task-cost/measure --label p-$1-big-lk --runs 3 --slots 8 --sample ace-rs/pcap/many_hosts.pcap --locks --backends
  fi
}
collect u5a u 5 lk; collect u10a u 10 lk; collect u3a u 3 lk; collect u8a u 8 lk
collect u10b u 10; collect u5b u 5; collect u8b u 8; collect u3b u 3
collect u5c u 5; collect u10c u 10; collect u3c u 3; collect u8c u 8
collect i5 i 5; collect i10 i 10; collect i3 i 3; collect i8 i 8
```

**The uninstrumented runs**, 9 kept runs of each size (three stacks of three), as the median (range). The root's lock statement is the sum, over a run, of `pg_stat_statements`' time for the two statements by which an end locks the root: `lock_root_for`'s, which a landing sends, and `SELECT pass … FOR UPDATE`, which the other ends send. `lock_root`'s, which eligibility, a mode switch and a type step send, took about 73 calls and 0.8 ms a run, and is left out. Almost all of that time is waiting:

| Eight samples at once | 3 | 5 | 8 | 10 |
|---|---|---|---|---|
| `ace compare`'s seconds | 10.87 (9.61–11.37) | 10.36 (9.59–11.12) | 10.36 (9.87–11.60) | 10.61 (9.84–12.37) |
| Core CPU-seconds | 1.77 (1.70–1.93) | 1.75 (1.71–1.93) | 1.73 (1.68–1.85) | 1.78 (1.69–2.16) |
| Postgres CPU-seconds | 2.78 (2.61–3.05) | 2.84 (2.75–3.08) | 2.96 (2.83–3.15) | 3.07 (2.90–3.64) |
| The root's lock statements, s a run | 1.37 (1.09–1.45) | 2.93 (2.59–3.45) | 5.30 (4.56–5.83) | 7.23 (5.73–9.80) |

| `many_hosts.pcap` | 3 | 5 | 8 | 10 |
|---|---|---|---|---|
| `ace compare`'s seconds | 5.34 (5.08–6.35) | 5.34 (5.08–6.60) | 5.33 (5.08–5.85) | 5.35 (5.08–5.84) |
| Core CPU-seconds | 2.00 (1.95–2.40) | 2.08 (2.02–2.61) | 2.10 (2.06–2.41) | 2.15 (2.14–2.31) |
| Postgres CPU-seconds | 3.40 (3.30–4.09) | 3.65 (3.49–4.42) | 3.78 (3.65–4.16) | 3.91 (3.74–4.45) |
| The root's lock statements, s a run | 3.99 (3.76–5.03) | 9.75 (9.22–12.17) | 19.12 (18.23–20.94) | 25.12 (24.52–29.92) |

**The sampled runs** (`--locks --backends`), each size's first stack, as each of the three runs. The lock wait is the core's backends sampled every 5 ms while waiting on a lock in either root lock statement. The connections in use are the core's backends outside `LISTEN` that were not idle, counted from the first sample with one busy to the last:

| | 3 | 5 | 8 | 10 |
|---|---|---|---|---|
| Eight at once: waiting for the root's lock, backend-s | 1.5, 1.6, 1.4 | 3.3, 3.1, 3.3 | 6.2, 6.9, 5.8 | 8.5, 8.1, 8.7 |
| connections in use, mean; every one busy, share of samples | 0.5, 0.5, 0.4; 7 to 8% | 0.7 each; 5 to 6% | 1.0 each; 4% | 1.2 each; 3% |
| `many_hosts.pcap`: waiting for the root's lock, backend-s | 4.9, 4.9, 4.9 | 11.3, 11.5, 12.2 | 22.1, 22.3, 23.7 | 29.9, 30.1, 31.1 |
| connections in use, mean; every one busy, share of samples | 1.5, 1.3, 1.8; 31 to 42% | 3.0, 2.8, 3.1; 34 to 39% | 4.4, 3.8, 4.6; 27 to 34% | 5.2, 4.9, 4.5; 25 to 28% |

The core opened as many connections as its pool allowed at every size, and never more: 3, 5, 8 and 10.

**The instrumented runs**, one stack of each size, as the median of every end over the three runs (the range of the runs' medians), ms:

| `many_hosts.pcap` | 3 | 5 | 8 | 10 |
|---|---|---|---|---|
| Lookup (3,189): waiting for a connection | 1.98 (1.93–1.99) | 1.48 (1.47–1.48) | 1.11 (1.07–1.17) | 0.92 (0.84–1.04) |
| the root's lock statement | 2.12 (2.06–2.21) | 5.07 (4.93–5.15) | 10.29 (9.98–10.42) | 13.73 (13.06–15.16) |
| under the lock, to `COMMIT` (the hold) | 1.58 (1.54–1.62) | 1.67 (1.65–1.70) | 1.68 (1.62–1.76) | 1.74 (1.65–1.90) |
| the end handled | 8.16 (7.98–8.28) | 10.89 (10.69–11.13) | 15.76 (15.08–16.28) | 18.32 (17.31–20.27) |
| its claim to the end answered | 31.82 (31.21–32.49) | 32.87 (32.73–32.98) | 34.08 (32.42–34.94) | 35.06 (33.05–39.31) |
| Parser with a result (792): the root's lock statement | 3.13 (3.05–3.18) | 5.83 (5.74–5.91) | 11.55 (10.51–12.67) | 14.87 (13.16–17.20) |
| under the lock (the hold) | 2.35 (2.33–2.45) | 2.56 (2.53–2.57) | 2.53 (2.41–2.60) | 2.67 (2.50–2.98) |
| its claim to the end answered | 40.35 (39.00–41.14) | 37.99 (37.42–38.34) | 42.72 (38.69–46.55) | 43.53 (40.35–47.51) |
| Parser declined (774): its claim to the end answered | 23.47 (22.71–23.87) | 23.43 (23.18–23.79) | 27.23 (26.15–27.87) | 29.81 (29.33–32.17) |
| The ends' handling, s a run | 16.96 to 17.34 | 21.23 to 21.86 | 29.32 to 32.31 | 34.89 to 44.52 |
| of it waiting for a connection; in the root's lock statement | 34 to 35%; 23 to 25% | 23%; 45 to 46% | 14 to 15%; 63 to 66% | 10%; 73 to 74% |
| `ace compare`'s seconds | 5.6, 5.6, 5.3 | 5.3, 5.3, 5.3 | 5.6, 5.6, 5.3 | 5.3, 5.3, 6.4 |

| Eight samples at once | 3 | 5 | 8 | 10 |
|---|---|---|---|---|
| Lookup (1,809): the root's lock statement | 1.29 (1.09–1.55) | 2.89 (2.67–3.16) | 4.77 (4.55–4.97) | 5.52 (4.73–6.06) |
| under the lock (the hold) | 1.64 (1.48–1.73) | 1.76 (1.69–1.83) | 1.89 (1.75–2.06) | 1.91 (1.77–2.00) |
| its claim to the end answered | 25.93 (24.21–29.31) | 24.79 (23.88–25.46) | 22.95 (22.05–25.00) | 22.10 (20.05–23.38) |
| Parser with a result (483): its claim to the end answered | 30.51 (28.27–32.72) | 28.91 (27.82–29.81) | 27.98 (25.63–31.15) | 26.45 (25.88–28.29) |
| The ends' handling: waiting for a connection; in the root's lock statement | 31 to 32%; 18% | 19 to 20%; 36 to 38% | 11%; 51 to 52% | 7 to 8%; 60 to 62% |
| `ace compare`'s seconds | 11.1, 11.9, 10.9 | 11.4, 10.6, 11.4 | 10.1, 9.8, 12.1 | 10.9, 10.3, 10.9 |

- **The hold didn't move.** A lookup's hold under the lock was 1.58 to 1.74 ms on `many_hosts.pcap` at every size, and a parser task's with a result 2.35 to 2.67. The pool sets how many ends wait for the lock, not how long each one holds it. Past 5, each added connection only lengthens the queue: from 5 to 10 a lookup's lock statement went from 5.1 to 13.7 ms on `many_hosts.pcap`, and the wait for a connection fell by only 0.56 ms.
- **What a task sees.** On `many_hosts.pcap`, where every end waits on one root, a declined parser task's claim to its end answered was 23.4 ms at 3 and at 5, 27.2 at 8 and 29.8 at 10. With the eight samples at once, where the roots wait on each other less, a lookup's went the other way: 25.9 ms at 3, 24.8 at 5, 23.0 at 8 and 22.1 at 10. Here the ranges of 5 and 10 don't overlap, but the instrumented build had one stack a size. Neither direction showed in a run's wall time.
- **At 3,** the root's lock statement fell to 40% of its time at 5, and Postgres used 0.25 CPU-seconds a run less on `many_hosts.pcap`. The wait moved to the pool: a third of the ends' handling was waiting for a connection, and every connection was busy in 31 to 42% of the samples. A lookup's claim, which takes its connection from the same pool, went from 1.22 to 1.29 ms at the median on `many_hosts.pcap`. A parser task's with a result went from 38.0 to 40.3 ms. With the eight samples its 9 runs had a median of 10.87 s against 5's 10.36, with ranges of 9.61 to 11.37 and 9.59 to 11.12. Its instrumented runs took 10.9 to 11.9 s against 10.6 to 11.4.
- **Why 5 stays.** A size is better only if runs are faster, and none were. Below 5, the pool starts to queue the lease's claims as well as the ends. Above 5, the cost goes up, in Postgres's CPU and its backends, the root's lock queue and the ends' tail, and nothing comes back. #32 cut the work under the lock, but every end of a root still goes through that lock one at a time, so the lock, not the pool, still sets the pace. A larger pool would pay off only once ends of the same root stop serializing on its row.

**What these numbers include.** `ace compare`'s wall time, in steps of about 0.3 s. `pg_stat_statements` was loaded in every run, with planning counted. The sampled runs ran with the 5 ms samplers, so their wall times run about 0.3 to 0.5 s above the plain runs'. The instrumented runs carry both patches' stamps and the pool's 5 ms log, and there was one stack of each size, against three for the uninstrumented build. Each stack's database held its collections' roots on top of each other, starting empty. A size's 9 runs came from three stacks spread over the hour, with the other sizes in between. Until this measurement, `measure --analyze` didn't know `lock_root_for`'s merged statement (#32's A1, `9f3eadb0`) or `lock_root`'s current one as root locks: `core_time` counted its wait as "waiting for another lock", `holders` left its waits out, and the sampled tables showed its text. `is_root_lock` and `query_class` now know both (`ROOT_LOCKS`). Analysed again, `p-u5a-big-lk`'s "waiting for another lock", 8,200 backend-ms a run (49% of the busy samples), is gone, and "waiting for the root's lock" went from 3,340 (20%) to 11,515 (69%). The holder's table went from 81 samples to 282. Adding `lock_root`'s statement changed nothing there: it ran in no kept run of that collection. The tables above don't depend on `measure`'s classification. Not measured: 4 slots, a pool of 4, 6 or 7, production-sized roots, many roots at once beyond the eight samples, and `ace serve-ai`, the hunter and `ace compare`, which keep `DbConfig`'s default of 10.

## Task depth on `queue.tasks` (#40)

Measured 2026-12-11 on the dev stack's PostgreSQL 18.7, ace-rs at `58f037f0` with #40's schema (`0113_task_depth.sql` and `queue::ensure_task_depth`'s `tasks_pending_depth` index) and queries.

**The short answer.** Keeping each task's observable depth in `queue.tasks.depth` with a partial index `tasks_pending_depth` on `(root_id, depth) WHERE state IN ('queued', 'delayed', 'running')` turns `tree::shallowest_pending` (run under the root's lock in `settle_paths`) into a single index probe and `tree::pending_above` into an index range check. On `tools/task-cost/settle-paths.sql`'s root of 20,000 observables and 29,997 queued tasks, `shallowest_pending` drops from 90,629 to 90,633 shared buffers and 21.3 to 39.1 ms to 3 to 4 buffers and 0.013 to 0.034 ms, and `pending_above` drops to 2 to 4 buffers and 0.010 to 0.020 ms across stale and fresh statistics, custom and generic plans, and both task states.

**Why the index stays narrow and the query uses `ORDER BY ... LIMIT 1`.** Adding `INCLUDE (module)` to `tasks_pending_depth` widened the index entries enough to raise its B-tree height above `tasks_by_root (root_id, state)` on a 1,020-task root newer than statistics (`cost=0.28..7.12` against `0.15..7.00`). On a one-row estimate for a new root, the planner then picked `Sort -> Index Scan using tasks_by_root` and read all 1,021 tasks. Keeping `tasks_pending_depth` on `(root_id, depth)` matches `tasks_by_root`'s 20-byte key width over strictly fewer or equal rows (unfinished states only), so its tree height never exceeds `tasks_by_root`'s. Writing `shallowest_pending` as `ORDER BY t.depth ASC LIMIT 1` with `t.depth IS NOT NULL` avoids the aggregate plan that a one-row estimate can pick for `min(t.depth)`.

**`tools/task-cost/settle-paths.sql` on 29,997 queued tasks.** Three runs of each mode, each on a fresh scratch database with `0113_task_depth.sql` and `tasks_pending_depth`. Each cell is the shared buffers read (identical across all three runs except where listed) and the median execution time in ms (range), from `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF)`:

| | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| Nothing pending above: `pending_above` (#30) | 90,629; 21.73 (19.93 to 23.24) | 90,629; 21.30 (20.80 to 22.38) | 90,629; 21.14 (20.95 to 21.33) | 90,629; 21.46 (20.05 to 21.61) |
| `pending_above` (#40) | 2; 0.012 (0.008 to 0.017) | 2; 0.018 (0.014 to 0.019) | 2; 0.015 (0.012 to 0.099) | 2; 0.020 (0.016 to 0.029) |
| `shallowest_pending` (#30) | 90,629; 21.30 (19.52 to 24.05) | 90,629; 21.78 (21.15 to 22.18) | 90,629; 39.11 (37.38 to 47.68) | 90,629; 21.85 (21.82 to 22.60) |
| `shallowest_pending` (#40) | 4; 0.034 (0.018 to 0.043) | 3; 0.016 (0.013 to 0.018) | 3; 0.023 (0.020 to 0.030) | 3; 0.017 (0.014 to 0.021) |
| A task pending above: `pending_above` (#30) | 6; 0.021 (0.016 to 0.021) | 6; 0.021 (0.019 to 0.025) | 6; 0.024 (0.017 to 0.025) | 6 or 90,633; 19.72 (0.033 to 22.37) |
| `pending_above` (#40) | 4; 0.010 (0.010 to 0.015) | 3; 0.012 (0.011 to 0.015) | 3; 0.020 (0.017 to 0.024) | 3; 0.013 (0.013 to 0.018) |
| `shallowest_pending` (#30) | 90,633; 23.21 (22.53 to 23.68) | 90,633; 22.32 (20.45 to 23.00) | 90,633; 36.93 (34.23 to 37.49) | 90,633; 22.49 (20.35 to 23.42) |
| `shallowest_pending` (#40) | 4; 0.013 (0.011 to 0.016) | 3; 0.015 (0.013 to 0.016) | 3; 0.017 (0.013 to 0.019) | 3; 0.013 (0.012 to 0.013) |

With `tasks_pending_depth` present on the table, #30's `pending_above` happened to scan it in depth order and stopped early on the depth-0 task in custom plans and one fresh generic run, then reverted to a bitmap heap scan (90,633 buffers, 19.7 to 22.4 ms) on the other two fresh generic runs. #40's `pending_above` and `shallowest_pending` stayed at 2 to 4 buffers and under 0.05 ms in every run of every mode.

**The tests.** `root_plans::pending_depth_reads_do_not_grow_with_unfinished_tasks` tests both `tree::shallowest_pending` and `tree::pending_above` on roots with 20 and 1,020 queued tasks at depth 3, one excluded `last_mod` queued task at depth 0, and optionally one non-excluded queued task at depth 0 added last in id order, across stale and fresh statistics and custom and generic plans. On HEAD (`58f037f0`) it failed on the first case (`small=41, large=2041`); with #40 every case stays at 2 rows or fewer. `root_plans::the_lookups_answer_as_the_joins_did` now checks `tree::shallowest_pending` directly against #30's SQL (`SHALLOWEST_PENDING_BEFORE`) alongside `pending_above` and `settle_paths` across all 40 varied roots. `tree::task_depth_tracks_observable_depth_on_queue_and_update` disables `tasks_fill_depth` around `Pending::flush` and `queue_hooks` (including `ON CONFLICT DO UPDATE`), re-enables it for raw inserts without `depth`, and verifies `queue.tasks.depth` syncs when `upsert_observable_at` or `add_from_result` lowers an observable's depth. `tree::ensure_task_depth_backfills_in_batches_and_recovers_invalid_index` leaves `tasks_pending_depth` `INVALID` and clears `depth` on 1,050 tasks, then verifies `Db::migrate` drops the `INVALID` index, backfills in two 1,000-row batches, rebuilds `tasks_pending_depth` valid without leaking `statement_timeout` into the pool, and fast-paths subsequent startups.

**What these numbers include.** Warm shared buffers in `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF)` on PostgreSQL 18.7 in the dev stack, comparing the SQL statements directly. Full-stack `tools/task-cost/measure` runs on the small 8-sample and `many_hosts.pcap` roots were not re-run: on those roots `shallowest_pending` already took under 0.7 ms a call, so the saving matters on large roots with tens of thousands of unfinished tasks.

## Scoped and unscoped eligibility reads (#38)

Measured 2026-12-11 on the dev stack's PostgreSQL 18.7, ace-rs at `809e847a` with `orchestrator::eligibility_read` split into separate scoped and unscoped statements.

**The short answer.** `orchestrator::eligibility_read` previously used one `UNION ALL` statement for both whole-root and scoped reads, filtering each branch with `($2::bigint[] IS NULL OR id = ANY($2))` (and `observable_id = ANY($2)` on `analysis.results` and `queue.tasks`). Under a generic plan Postgres cannot push an `IS NULL OR = ANY($2)` predicate into the `(root_id, id)` or `(root_id, observable_id)` index conditions, so a scoped read scanned the entire root on all three tables. With Postgres's default `plan_cache_mode = auto`, seven unscoped calls on one connection were enough to switch that prepared statement to a generic plan for subsequent scoped landings. Splitting `eligibility_read` into a scoped statement (`WHERE root_id = $1 AND id = ANY($2)` / `observable_id = ANY($2)`), an unscoped statement (`WHERE root_id = $1`), and an empty-slice fast path gives each shape its own prepared statement and plan. On `tools/task-cost/merged-reads.sql`'s 20,000-observable root (40,000 results and 40,000 tasks), a scoped generic read of 20 observables drops from 2,317 buffers and 8.43 to 13.97 ms (stale) and 1,627 buffers and 7.92 to 19.25 ms (fresh) to 16 buffers and 0.039 to 0.084 ms (stale) and 14 buffers and 0.041 to 0.146 ms (fresh).

**20,000-observable root, scoped read of 20 observables and whole-root read.** Three runs on fresh scratch databases populated with `merged-reads.sql`'s schema and row counts (five analyzed roots of 2,000 observables, then one root of 20,000 observables, two results and two done tasks each). Each cell is shared buffers read (identical across all three runs) and the median execution time in ms (range), from `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)`:

| | Stale, custom | Stale, generic | Fresh, custom | Fresh, generic |
|---|---|---|---|---|
| Scoped: before (`IS NULL OR ANY`) | 21,011; 6.17 (5.65 to 11.03) | 2,317; 9.57 (8.43 to 13.97) | 14; 0.041 (0.040 to 0.045) | 1,627; 8.73 (7.92 to 19.25) |
| Scoped: after (`ANY`) | 21,011; 6.14 (5.95 to 12.47) | 16; 0.043 (0.039 to 0.084) | 14; 0.040 (0.039 to 0.042) | 14; 0.042 (0.041 to 0.146) |
| Whole root: before | 2,361; 12.28 (11.01 to 17.65) | 2,317; 10.89 (10.59 to 20.15) | 2,907; 21.61 (21.08 to 48.71) | 1,627; 10.94 (9.82 to 16.81) |
| Whole root: after | 2,361; 11.37 (11.13 to 16.03) | 2,317; 20.72 (20.21 to 34.32) | 2,907; 21.89 (20.64 to 51.57) | 1,627; 9.95 (8.97 to 15.27) |

The stale custom scoped plan still scans the root's observables by `root_id` alone (21,011 buffers) because of the one-row estimate for a root missing from statistics (#37). Both generic scoped plans and the fresh custom scoped plan now use the `(root_id, id)` and `(root_id, observable_id)` indexes across all three branches.

**The tests.** `root_plans::the_scoped_eligibility_read_reads_the_same_rows_however_large_the_root` runs `orchestrator::eligibility_read` for 20 target observables (with 40 results and 40 incomplete tasks) beside 0 and 1,000 extra observables under `plan_cache_mode = force_generic_plan`, with both stale and fresh statistics, and bounds rows read per table (`analysis.observables`, `analysis.results`, `queue.tasks`). On HEAD (`809e847a`) it failed on the first case (`fresh=false, analysis.observables: 60, 1060`); with #38 all three tables stay constant. `root_plans::unscoped_eligibility_reads_do_not_switch_scoped_reads_to_a_whole_root_scan` runs seven unscoped calls on one connection under Postgres's default `plan_cache_mode = auto`, checks that an empty slice reads zero rows, and checks that a following scoped call on that connection reads constant rows across all three tables. `root_plans::the_lookups_answer_as_the_joins_did` now also checks `only = Some(&[])` alongside `None` and `Some(ids)` across all 40 varied roots.

**What these numbers include.** Warm shared buffers in `EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF)` on PostgreSQL 18.7 in the dev stack, comparing the SQL statements directly. Full-stack `tools/task-cost/measure` runs on the small 8-sample and `many_hosts.pcap` roots were not re-run.

## Root statistics on `root_id` (#37)

Measured 2026-12-11 on the dev stack's PostgreSQL 18.7, ace-rs at `809e847a`, comparing default statistics (`default_statistics_target = 100`) against `ALTER COLUMN root_id SET STATISTICS 1` (`0116_root_id_statistics.sql`) on eight per-root tables (`analysis.observables`, `analysis.results`, `analysis.result_additions`, `analysis.files`, `analysis.relationships`, `analysis.directive_sources`, `analysis.detections`, and `queue.tasks`).

**The short answer.** Capping `root_id` to one most-common value stops an un-analyzed root from being estimated at one row on small databases (2 to 100 roots) and on skewed large databases (500 roots where a few huge roots consume over 95% of MCV frequency). Every pre-#30 join, every pre-#36 walk, and every remaining HEAD join on those eight tables stays bounded on a stale root under custom plans. On a 500-root database with heavy size skew, setting `STATISTICS 1` cuts stale-root custom queries from 244 to 5,214 ms (up to 25 million rows read) down to 0.02 to 9.3 ms, while adding 1.6 to 4.4 ms at most on the already-analyzed second-largest root (`known_huge2`, dropped from MCV) and leaving generic plans unchanged.

**Why eight tables, not four.** Setting `STATISTICS 1` on only the four tables originally named in #37 (`observables`, `results`, `result_additions`, `tasks`) left `analysis.files` and `analysis.relationships` with 100-entry MCV lists that still estimated a new root at one row. On a 3-root base with 10,000 extra rows in the stale root (custom plan, 3 runs after a warm-up):

| Statement | Default (100) | `STATISTICS 1` (4 tables) | `STATISTICS 1` (8 tables) |
|---|---|---|---|
| `ace-search` additions + files | 150,225,021 rows; 33,447.41 ms | 100,220,002 rows; 7,658.88 ms | 20,002 rows; 20.08 ms |
| `Orchestrator::take_kept_types` (whole root) | 38,214,754 rows; 2,840.15 ms | 15,374 rows; 963.15 ms | 20,404 rows; 2.39 ms |
| `Orchestrator::take_kept_types` (20 ids) | 111,053 rows; 12.62 ms | 5,263 rows; 0.40 ms | 263 rows; 0.04 ms |
| `type_step::kept` (20 files) | 50,311,327 rows; 21,791.67 ms | 5,061 rows; 0.56 ms | 61 rows; 0.06 ms |
| `takes::origins` (1 file) | 10,177 rows; 4.34 ms | 137 rows; 0.20 ms | 137 rows; 0.22 ms |
| `pre-#30 pending_above` | 200,842 rows; 91.03 ms | 42 rows; 0.03 ms | 42 rows; 0.03 ms |
| `pre-#30 tasks_without_result` | 200,575 rows; 15.36 ms | 230 rows; 0.05 ms | 230 rows; 0.04 ms |
| `pre-#30 root_tasks` | 401,302 rows; 182.36 ms | 242 rows; 0.05 ms | 242 rows; 0.05 ms |

**Many roots of skewed sizes (500 roots).** Two 500-root bases were built from the migrated template, each large enough (44,000+ observables, 77,000+ results, 66,000+ tasks) that `ANALYZE` samples 30,000 rows rather than scanning whole tables, with autovacuum disabled on the eight tables:

- `skewed500`: 400 roots of 10 observables (3 files), 80 of 100 (20 files), 15 of 600 (100 files), 3 of 4,000 (700 files), plus three analyzed test roots: `known_huge1` (6,041 observables, the single MCV kept under `STATISTICS 1`), `known_huge2` (5,041 observables, in MCV under default 100 but dropped under `STATISTICS 1`), and `known_tiny` (41 observables). Two un-analyzed stale roots (`stale_huge` with 5,041 observables and `stale_tiny` with 41) were inserted after `ANALYZE`.
- `extreme500`: 490 roots of 3 observables (1 file) and 8 of 4,000 (700 files), plus the same five test roots. Under default statistics, the 11 huge roots took 96% to 97% of `most_common_freqs`, leaving non-MCV roots estimated at 1.0 row in `analysis.files` and 3.0 rows in `analysis.observables` even with 501 analyzed roots.

Custom plans on `stale_huge` and `known_huge2` (rows read; shared buffers; median ms over 3 runs after a warm-up):

| Statement | `skewed500` `stale_huge` default vs `STATISTICS 1` | `extreme500` `stale_huge` default vs `STATISTICS 1` | `skewed500` `known_huge2` default vs `STATISTICS 1` |
|---|---|---|---|
| `type_step::kept` (20 files) | 5,082; 12,638; 2.23 vs 62; 105; 0.07 | 12,656,435; 29,377,067; 5,214.30 vs 62; 105; 0.06 | 62; 128; 0.06 vs 62; 128; 0.05 |
| `ace-search` additions + files | 10,021; 37,996; 8.78 vs 10,002; 37,954; 10.77 | 25,110,061; 656,843; 1,877.80 vs 10,002; 37,861; 9.30 | 32,542; 855; 4.69 vs 10,002; 37,328; 9.09 |
| `Orchestrator::take_kept_types` (all) | 7,564; 12,622; 244.37 vs 7,564; 12,622; 3.97 | 9,531,904; 338,869; 770.20 vs 7,564; 11,785; 4.07 | 7,564; 626; 1.43 vs 7,564; 12,630; 3.00 |
| `Orchestrator::take_kept_types` (20 ids) | 5,064; 12,658; 2.55 vs 44; 125; 0.05 | 55,254; 13,381; 7.46 vs 44; 125; 0.04 | 44; 148; 0.05 vs 44; 148; 0.05 |
| `Orchestrator::show_types` (20 ids) | 5,042; 12,598; 2.72 vs 22; 65; 0.03 | 5,042; 11,761; 2.68 vs 22; 65; 0.03 | 22; 88; 0.03 vs 22; 88; 0.03 |
| `tree::relationships` | 10,051; 12,727; 4.63 vs 10,051; 14,488; 4.65 | 10,051; 11,892; 802.30 vs 10,051; 14,670; 4.79 | 98,255; 5,475; 6.63 vs 10,051; 14,624; 4.33 |
| `remediation_timeline` | 5,042; 12,654; 4.49 vs 5,042; 12,654; 5.32 | 5,042; 601,381; 343.02 vs 5,042; 11,818; 4.72 | 5,042; 658; 2.65 vs 5,042; 12,662; 4.77 |
| `takes::origins` (1 file) | 5,183; 14,746; 2.51 vs 143; 450; 0.22 | 5,183; 14,926; 2.56 vs 143; 450; 0.24 | 143; 522; 0.21 vs 143; 522; 0.22 |
| `pre-#30 pending_above` | 42; 63; 0.02 vs 42; 63; 0.04 | 100,842; 289,602; 47.88 vs 42; 62; 0.02 | 42; 62; 0.03 vs 42; 62; 0.02 |
| `pre-#36 observables_below` | 100,638; 15,088; 9.59 vs 65; 193; 0.11 | 100,638; 14,251; 10.59 vs 65; 193; 0.10 | 65; 215; 0.10 vs 65; 215; 0.09 |
| `pre-#36 yara_rules_below` | 100,718; 2,685; 7.42 vs 137; 144; 0.13 | 100,718; 2,684; 7.67 vs 137; 143; 0.12 | 137; 144; 0.10 vs 137; 144; 0.12 |

Generic plans were identical between default and `STATISTICS 1` across every root and statement. On `known_tiny` and `stale_tiny`, `STATISTICS 1` matched or beat default statistics on every statement. On `known_huge2` under custom plans, dropping the second-largest root from MCV switched a few whole-root reads from bitmap/hash plans to linear index nested loops (+1.6 to +4.4 ms on 5,000 observables, while `tree::relationships` sped up from 6.63 to 4.33 ms because default statistics scanned the whole table). One edge case stays: when a brand-new database has only one analyzed root, a single MCV still covers 100% of rows (`mcv_sum = 1.0`), so the second root can still see a one-row estimate until a second root is analyzed; #30's, #36's, and #40's query shapes remain in place and cover that window and generic plans.

**The tests.** `root_plans::root_id_statistics_leave_unknown_roots_above_one_row` verifies `attstattarget = 1` on `root_id` for all eight tables and that `ANALYZE` on three populated roots leaves at most one MCV with `sum(most_common_freqs) < 1.0`. `root_plans::the_walks_read_the_same_rows_however_large_the_root` removes the `#37` carve-out that allowed `takes::origins` under `Plan::Custom` to scan the larger root's observables once (before `0116_root_id_statistics.sql`, it failed with `99, 1099`). `root_plans::original_joins_stay_bounded_on_a_stale_root` checks all four pre-#30 joins (`PENDING_ABOVE_BEFORE`, `LAST_PENDING_BELOW_BEFORE`, `TASKS_WITHOUT_RESULT_BEFORE`, `ROOT_TASKS_BEFORE`) on a stale root under `Plan::Custom` (failed before 0116 with `PENDING_ABOVE_BEFORE: 442, 20442`). `root_plans::file_and_relationship_joins_stay_bounded_on_a_stale_root` checks `type_step::kept` and the root relationships join on a stale root under `Plan::Custom` (failed before 0116 with `type_step::kept: 254, 1030661`).

**What these numbers include.** Warm shared buffers in `EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON)` on PostgreSQL 18.7 in the dev stack on synthetic roots with autovacuum disabled. Not measured: production data with cold disk buffers, or full-stack `tools/task-cost/measure` runs.

## Ranked, and what could be cut

The ranking is by the mean share of a declined parser task's 11.11 ms, the most common task that runs a process. Containment itself is 0.10 ms and stays.

| Rank | Stage | Mean ms | Share |
|---:|---|---:|---:|
| 1 | Starting and ending the process: fork and exec, the loader, exit and reap | 3.75 | 34% |
| 2 | The core's handling of the end | 2.80 (5.7 for a lookup, 8.6 for a parser task with a result) | 25% |
| 3 | The core's claim and lease decision | 2.30 | 21% |
| 4 | Everything else in the process: setup, containment, request, module, reply | 0.93 | 8% |
| 5 | The input fetched from the bucket | 0.62 | 6% |
| 6 | The HTTP hops: the lease's answer, the end and its answer | 0.40 | 4% |
| 7 | The pool's own bookkeeping: the task's start, directory, pipes, the slot given back | 0.30 | 3% |

**1. The process's start and end (3.75 ms, 34%).**

- *Link the pool binaries as non-PIE executables* (#21). **Decided 2026-12-02: PIE kept, #21 closed as measured and declined**, because ASLR on the hostile-file parser's image is worth more than about 1.3 ms of loader time (1.1 ms, about 10%, of a declined task's slot time) and 1.4 ms of CPU a task process, and packed relocations, the only option that keeps ASLR, are slower. #24 below was to take the loader out of slot time instead, and was measured and dropped too, so the loader stays in each task's slot time and the 1.4 ms of CPU (about 35% of the process's) stays spent (*Non-PIE or packed relocations, in the stack*). Measured alone above, it saved 1.2 to 1.5 ms of wall time and CPU a start. It costs ASLR for the binary's own image: the code and data of the process that parses a hostile file would sit at fixed addresses, which makes an exploit easier to write. Shared libraries, the heap and the stack stay randomized. Containment is unchanged, but losing ASLR is a weaker defence, and the owner kept ASLR. Packed relative relocations (`-z pack-relative-relocs`), the middle ground that keeps PIE, made the start 0.4 ms slower. In the stack, non-PIE took "process: loader to main" from 2.49 to 1.18 ms.
- *Start the next task's process before its lease arrives* (#24). **Measured 2026-12-02 and dropped by the owner; #24 closed as not planned** (*Task processes started ahead of their tasks (#24, dropped)*). The supervisor kept one started process per free slot waiting on stdin, past exec, the loader and the type install, and a leased task's request went to it, so one task still got one process and nothing moved across containment. The estimate was about 3.4 ms of slot time and latency a parser task and no CPU. At one slot a parser task's time from the claim to its end answered fell by 2.4 to 3.9 ms, less than estimated because the core's end handling of a declined task rose by 1.2 ms, unexplained; at 8 slots with the samples one at a time it fell beyond HEAD's spread too, and with the samples at once and on `many_hosts.pcap` within it. No run's wall time or CPU moved, at one slot or at 8, and the lookups were 7 ms slower with the samples one at a time. So the loader stays in each task's slot time, and PIE is kept for ASLR (PLAN.md decision 78). As for #23, the target is the core's end handling at 8 slots (#27), not the parser pool.
- *A fork server.* One uncontained, single-threaded process per pool, started once, would fork a child per task. The child builds its module and contains itself as now. This saves exec and the loader (about 3.2 ms) and most of their CPU (about 2.4 ms). The cost is that every task process shares the fork server's address-space layout, so all of them sit at the same addresses, and the server has to stay single-threaded and clean of any task's data. It is more code in the supervisor than the other two. Not chosen.
- *Reuse one contained process for several tasks of a module* (the issue's first idea). This would save the whole 3.75 ms and most of the process's CPU, but it breaks one task per process: a file that exploits the module could forge the results of every later task that process runs. That is a change to containment, so it isn't a candidate.

**2. The end's handling in the core (2.80 ms declined; 5.7 to 8.6 ms with a result).**

- *Free the slot once the process is reaped, and send the end in the background* (#23). **Measured 2026-12-02 and dropped by the owner; #23 closed as not planned** (*The slot given back before the end (#23, dropped)*). The estimate was 3.04 ms of slot time for a declined parser task, 9.08 for one with a result and 5.89 for a lookup; at one slot it saved 2.3 to 2.9, 6.4 to 7.9 and 3.8 to 4.6, and the slot then idled behind the one end permit the owner's bound allowed. At the stack's 8 slots no run was faster or cheaper beyond the spread: the runs wait on the core, where a declined task's end takes 7.8 to 23 ms instead of 1.5, and an end sent while the next task runs only lands later. The core's end handling (#27), not the slot, is what to cut.
- *Load only what the `pre` rules need, not the whole tree, at each landing* (#22, in `hooks::pre` and `hooks::load`). This saves about 1 ms of Postgres time a landing on these small roots, and more on large ones up to the 20,000-row caps, since the load grows with the root. It also shortens the time the root's lock is held, which the other ends wait on. The risk is that a `pre` rule reading something outside what's loaded stops matching. So the narrower load would have to be derived from the rules, as `details_of` already does for results. To verify, on a before-and-after `pg_stat_statements` pair #22 records on one stack (the table above is from one run on an earlier build): the `hooks::load` statements leave the top rows, "core: the end handled" falls for tasks with a result, and the e2e comparison has the same report. Measured in *A narrower load for `hooks::pre` (#22)*: the end handled fell by 0.6 to 2.1 ms for tasks with a result on these samples, and to 55 to 59% of HEAD's second set on a root of 376 observables.
- *Why a skipped end takes 1 to 3 ms* was not split further. `worker.complete` takes the root's lock, and the completion check and the run-last wake follow. In the first collection, the skipped ends of `yara_scanner_v3_4` and `site_tagger` took 3.0 and 2.9 ms at the median, and `nrd_analyzer`'s took 1.0 ms. The difference is likely the wait for the root's lock while a sibling lands, and it wasn't confirmed.

**3. The claim and the lease's decision (2.30 ms, 21%).**

- *The file's record and download URL* (0.67 ms of the decision) are made for every task of a file, and a file's tasks are queued about 50 at once (`lease.md`). A pool-side cache by sha256 (under 5 below) would let the core send the sha256 alone after the first task of a file in that pool, but the core would still have to settle the path. The estimate is up to 0.7 ms a task after the first of a file, and it wasn't measured.
- *Batching* already happens at more than one slot (`lease.md`: one claim for about five tasks at 8 slots). At one slot nothing batches. The claim's 0.7 ms is per request, not per task, under load.
- *For `lure_url_analyzer`,* reading the root's tree is 3.4 ms and the runs-last check 1.2 ms, on each of its tasks. It is one task per email file, about 69 runs and 0.3 s over the sample set: not worth a change by itself.

**4 and 7** are 1.2 ms together, spread over many small stages. None is over 0.2 ms except the module's run, which is the module's own work.

**5. Fetching the input (0.62 ms, 6%).**

- *Fetch the file only when `analyze` reads it.* A contained process can't reach the bucket, so the supervisor would have to serve the bytes over a pipe on demand. Most declined parser tasks left today decline after reading the bytes (YARA, the XLM and archive checks), so the saving is small: at most the 0.6 ms on tasks that never open their file, which weren't counted. This is not recommended.
- *Keep a file's bytes in the pool, by sha256,* for the next task of the same file in the same pool. This saves about 0.7 ms and a request to the bucket on most of a file's tasks after the first. It costs bounded disk in the pool and a check of each file's sha256 when it is fetched. The bytes stay outside the task process until its request names them, as now.

**What the numbers say about scale.** For every 1,000 task processes, non-PIE linking would have saved about 1.4 CPU-seconds and 1.0 to 1.2 slot-seconds by the medians (declined: PIE kept), and pre-spawned processes (#24, dropped) about 2.5 slot-seconds at one slot and no CPU. Neither #24 nor freeing the slot before the end is answered (#23, dropped) saved any run time at 8 slots: #23's ends only landed later, and the parser pool was likely not what the runs waited on (*Task processes started ahead of their tasks (#24, dropped)*, *Why it was dropped*). The `hooks::load` change would save Postgres time that grows with the root. In this harness 443 of a run's 1,090 pool tasks were task processes.

## What else the numbers include

- **One slot a pool.** Each pool runs one task at a time, but the three pools run together, so ends of the same root contend for the root's lock. That contention is in "the end handled", and more slots would make it larger. A wait for a lock and work under one can't be told apart in these stamps; the #27 section's stamps split them.
- **Small roots.** The eight samples make about 140 tasks each. Anything that reads the whole root, such as the lease's tree for lure and `hooks::load`, would cost more on a production alert.
- **The realtime clock.** The stages are differences between realtime stamps taken in different containers. An NTP adjustment during a run would show as a negative or inflated stage. None was negative, and the means add up to the measured total within 0.01 ms.
- **Release binaries from the dev container**, built with mold, as the stack's prebuilt images use. The loader script ran in the pool's image from HEAD, not in the stack.
- **A warmed stack, in order.** The harness discards one run before keeping three, so the binaries and libraries are in the page cache and the core's statements are planned. A pool's first task after it starts would cost more. HEAD's runs came first, on a new stack, and the instrumented build's after them on the same database, which then held HEAD's rows too.
- **The machine was not idle.** ace3's stack was up on the same VM with no work. A site's dev stack had five pool containers in a restart loop (restarting every 45 s or so), which adds a little CPU load.
- **The statement statistics** are from one run on the first instrumented build, the day before the stage tables. They aren't from three runs, and they show which statements cost, not a figure to compare against: #22 records its own before-and-after pair on one stack.

## Not measured

- The stages at more than one slot, except #23's and #24's runs at 8 (*The slot given back before the end (#23, dropped)*, *Task processes started ahead of their tasks (#24, dropped)*), which show the end's handling in the core growing with the slots. `lease.md`'s batching changes the claim's share, and lock contention changes the end's.
- A production ruleset or a production-sized alert.
- How long a skipped end waits for the root's lock, separately from the work done under it, at one slot. At 8 slots it is split in *The core's end handling at 8 slots, and PostgreSQL 19 (#27)*.
- What makes the in-stack start about 1.1 to 1.5 ms longer than the same start alone (*The loader, measured alone*).
- The fork server: the estimate above is from these stages, not from a build. The pre-spawned process was built and measured for #24, and dropped. The packed-relocation and non-PIE builds were measured for #21.
- The x86-64 build, whose loader and relocations differ.
