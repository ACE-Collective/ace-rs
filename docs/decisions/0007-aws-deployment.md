# 0007: ace-rs on AWS, with Lambda for the pools

Status: accepted on 2026-12-05 by the owner, in a design session, except the items under *Open*,
which are still open. It settles the deployment questions `0006-analysis-tree-storage.md` left open
and relies on that record's storage conclusion: the analysis tree stays in Postgres, as rows.

## Why

The owner and another developer decided to deploy ace-rs on AWS Lambda and other AWS services from
the start. The other path was to deploy the current design, Compose's containers on always-on
hosts, and rework it for AWS later. This record says what runs where, what ace-rs changes to get
there, and what is still to measure.

What production does now, from 7 days of ace3's production logs (aggregates only):

- about 185,000 roots a day;
- about 1,300 module runs a second on average, and about 4,350 in the busiest hour.

ace3 runs on always-on nodes sized for its peak. The owner expects ace-rs on AWS to cost less than
those nodes; cost isn't a hard constraint.

## Where things run

### Lambda

Every function is arm64, from a container image in ECR.

| Function | What one invocation does |
|---|---|
| Parsers | About 10 tasks from SQS, with no batching window. Each task runs in a fresh child process. |
| Lookups | About 10 tasks, run concurrently in the one process. |
| Sandbox tools | One task. js-deobfuscator becomes a sandbox tool. |
| Phishkit | One task, in a function of its own. |
| YARA | Tasks against the compiled ruleset, which is already built for each signatures commit and kept in the bucket. The function loads it from S3 at cold start. |
| Remediation actions and RTR commands | One action or command, delivered through SQS as the pools' tasks are. |
| Collectors and hunts | One pass. The position is kept in Postgres. |
| The scheduler tick | Runs once a minute, from an EventBridge rule. It runs today's scheduler claim logic, so the site overlay still sets the schedules. |

Lambda's limit for one invocation is now 30 minutes. No sandbox tool needs more: the largest tool
deadline is pcap_analyzer's 360 s (`crates/ace-mod-pcap/src/analyzer.rs`), and ace3's worst total
for a whole root's qrcode runs was about 8.7 minutes, from ace3's production logs (aggregates
only).

### Fargate

Two services run from one image:

- **The core.** It handles task ends and eligibility, decides what runs next, and sends new tasks to
  SQS.
- **The API and GUI**, behind an ALB. The GUI holds live SSE streams open, so the ALB's idle timeout
  is raised above the stream's quiet time, or the stream sends a keepalive byte. An HTTP/2 PING
  doesn't count as activity for the ALB.

Phishkit falls back to a Fargate task per scan only if its scans prove too long for Lambda.

## Data

- **Postgres is the record of every task** (`queue.tasks`). SQS only delivers.
- **Aurora PostgreSQL 18.** Aurora offers 19 only in preview. ace-rs moved down to PostgreSQL 18.7
  with pgvector 0.8.2 in PLAN.md 8.1, after verifying nothing in ace-rs needs 19 or pgvector 0.8.3+,
  and moves back to 19 when Aurora supports it. Which search index ace-rs uses, Qdrant or pgvector,
  is still `0002-search-index.md`'s open question; Aurora's newest pgvector is 0.8.2, which the
  stack now builds.
- **No RDS Proxy.** The core and the API connect to Postgres, and so may the scheduler tick, the
  collectors and the hunts (the owner, Q31), each with its own credentials from Secrets Manager
  and a small concurrency cap. Parsers, sandbox tools, scanners and lookups never hold database
  credentials: they report through the core's internal API, as the pools do now. RDS Proxy would
  also pin the connections that `LISTEN` or call `set_config(..., true)`, which removes most of what
  it offers.
- **File bytes in S3.**
- **Configuration in a versioned S3 location**: the overlay, the observable types file, the
  settings files and the signatures data. Each component reads them at cold start. A long-running
  component checks them again about once a minute, as PLAN.md decisions 65 and 66 have it.
- **Secrets in Secrets Manager**, through a new overlay secret form, `aws-secret:<name>`, read at
  start and cached. Each function has its own IAM role, which can read only that function's
  secrets.

## How work moves

- **One SQS queue per function**, the email collector's included. Each has a redrive policy to a
  dead-letter queue of its own, and an alarm on that queue's depth (*Logs and traces*).
- **The core sends a task's message after it commits the task's row.** A sweep in the core sends
  again any queued task whose message went missing. The lease check that exists now stops a task
  running twice, and it covers SQS's at-least-once delivery the same way.
- **Delays.** A delay of up to 15 minutes is SQS's `DelaySeconds` on a standard queue. A longer
  one stays a `run_after` in Postgres, and the scheduler tick releases it when it is due. EventBridge
  Scheduler isn't used for delays: its precision is 60 s.
- **The email collector already reads an SQS queue**, so an SQS event source mapping triggers it
  directly.
- **Every function has a maximum-concurrency cap**, so a burst waits in SQS instead of swamping the
  core and Postgres. The caps are set from the measurements redone in staging.
- **The core keeps deciding under the root's lock.** The design session proposed a per-root FIFO
  decider: an SQS FIFO queue whose message group is the alert, so that SQS hands each alert's
  messages to one consumer at a time, in order. It isn't adopted. The load test's follow-up
  (`docs/measurements/load.md`, *Follow-up (a)*) found that on the laptop's stack the core's
  connection pool isn't the cap and the root lock isn't the main one: two and four times the core's
  connections and a second core process raised the cap by 2.5 to 5%, and a claim order that halved
  the lock's waits raised it by about 6%. Its best lead, not confirmed, is the pools' pull loop: each pool
  process keeps one lease request in flight, and the parser pool left 2 to 3 of its 8 slots idle
  with 900 to 12,000 tasks queued. On Lambda that loop goes: SQS's event source mapping polls the
  queue and invokes the function with a batch of tasks, so no pool process waits on a lease request
  of its own. A decider is added later only if the core becomes the bottleneck.

## Network

One VPC, with separate subnets:

- lookups and phishkit reach the internet through a NAT gateway;
- parsers and sandbox functions reach only the core's internal API, behind an internal ALB, and S3,
  through a gateway endpoint; they have no route to the internet;
- the core, the API and Postgres sit in private subnets.

SQS and the other AWS services each get an interface endpoint where a subnet with no internet route
needs them.

A parser's process can read its function's credentials and the files of its batch (*Containment*),
so the two ways out of a subnet with no internet route are closed too: the S3 gateway endpoint's
policy allows only ace-rs's buckets, and a Route 53 Resolver DNS Firewall on the parser and
sandbox subnets answers only the names those functions use.

## Containment

ace-pool's containment doesn't work on Lambda, and of what a weaker containment could use only
rlimits are left (`docs/measurements/lambda-containment.md`). Lambda's kernel is 5.10, without
Landlock, and its own seccomp filter refuses `prctl` whole, `seccomp`, `unshare`, `chroot` and
`ptrace`. The owner accepts Lambda's microVM, one per execution environment, as the boundary
(Q16). Inside it, a hostile file's parser process can read the handler's environment, the function
role's credentials included, and reach the Lambda runtime API, and should be assumed to read the
handler's memory. So a parser function runs with:

- a role that can do nothing but write its own logs, since its credentials are readable;
- its input passed in the message, or through a pre-signed URL, instead of read with the role;
- a short-lived token that can report only its own task;
- no network route beyond the core's internal API and S3, though the runtime API stays reachable;
- a fresh child process per file, under ace-pool's rlimits with `RLIMIT_NPROC` 0, so it can't
  start a process that outlives it, killed at its deadline, with `/tmp` wiped after it.

**Batches stay at about 10 tasks** (the owner, Q33). A file whose parser it takes over can be
assumed to read the other tasks of its batch from the handler's memory: their inputs, and their
report tokens, with which it could report false results for up to nine tasks SQS happened to batch
with it, until the tokens expire. Taking it over needs code execution in a parser, most plausibly
through a vendored C or C++ library. One task an invocation would remove this for about $0.18 more
per million parser tasks in Lambda's request fees, plus SQS's receives; the owner keeps batches
for now.

Lambda reuses warm environments. `/tmp`, memory and leftover processes persist from one invocation
to the next, even after a crash. Lambda can't run a task as a different user.

The owner's view: Lambda's isolation already reduces the risk compared with ace3's shared VMs.

## Logs and traces

- JSON logs go to CloudWatch Logs, in the Standard class, kept 30 days. A subscription filter can
  forward them through Firehose to a site's log platform; without one, CloudWatch is the long-term
  home.
- For scale, ace3 logs about 16 GB a weekday and 5 GB a weekend day, about 390 GB a month. ace-rs's
  share is estimated at a half to three quarters of that.
- Operators hear of what Lambda does outside ace-rs's code through CloudWatch alarms: on each
  function's errors, which count an invocation Lambda killed at its timeout or for memory, on its
  throttles, and on each dead-letter queue's depth. Where ace-rs's own code sees a failure, such as
  a task it can't report, it logs an ERROR line as well.
- Traces go through OpenTelemetry to X-Ray.
- JSON output also fixes #62: a JSON log carries no colour codes.

## What ace-rs changes

1. SQS delivery beside the lease API.
2. The `aws-secret:` secret source.
3. Configuration and signatures data read from S3.
4. A time limit on each collector pass, 5 minutes by default and configurable. A pass saves its
   position before the limit.
5. A collector that keeps its position in memory keeps it in Postgres instead.
6. The default hunt `query_timeout` cut from 30 to 25 minutes, under Lambda's 30. ace3's longest
   query took about 24 minutes, and only 3 of about 345,000 runs in a week passed 20 (ace3's
   production logs, aggregates only).
7. The scheduler tick as a Lambda entry point.
8. PostgreSQL 18 (*Data*).
9. A Terraform module in ace-rs (`deploy/aws/` or similar). It is generic, and a site's private
   repository instantiates it with the site's settings.
10. A Lambda handler entry point for each pool binary.
11. In the AWS build, the scanner pool's code that drives Docker is replaced.

## Local development

- AWS Emulator (its latest release, v1.0.1046 when checked) provides SQS (standard and FIFO), S3,
  EventBridge rules and Scheduler, Secrets Manager, CloudWatch Logs and ECS RunTask.
- Postgres runs as ace-rs's own container.
- The emulator can't yet run `provided.al2023` functions, which Rust's are, or arm64 images: 29 of
  its own 31 checks for them fail. `ReportBatchItemFailures` fails too. So ace-rs's Lambda code runs
  locally as containers, through a small stand-in that reads the emulator's SQS queues and invokes
  the handlers.
- The gap is reported upstream, and the stand-in goes when the emulator supports Lambda's runtime.
- Today's Compose stack retires once the new local stack runs real alerts and passes the ace3
  end-to-end comparison.

## Rollout

Staging first, in shadow mode: it receives the same submissions as ace3, and its results are
compared with ace3's. The performance measurements are redone there, and the concurrency caps and
the cost estimate below are filled in from them.

## Cost, roughly

There is no total here: the numbers that would make one come from staging. What is known is the
prices and the shape. All prices are list prices for the first tier.

**Compute.** Lambda arm64 costs $0.0000133334 per GB-second. A function gets one vCPU at 1,769 MB,
so a busy vCPU costs about $0.085 an hour. Fargate arm64 costs $0.03238 per vCPU-hour plus $0.00356
per GB-hour, about $0.040 for a vCPU with 2 GB. Lambda is cheaper when Fargate would sit more than
about half idle. Production's average-to-peak ratio is about 0.3, so capacity sized for the peak
would sit about 70% idle.

```
Lambda cost a month = Σ over functions (invocations × billed duration × memory in GB) × $0.0000133334
                    + invocations × $0.20 per million
```

Billed duration is where the estimate is weakest. A module's own work a task, over the load test's
three collections (`docs/measurements/load.md`, *A module's own work a task*), is 0.12 to 0.18 ms
at the median and 4.0 to 5.3 ms at p99 for a parser, and 1.5 to 1.6 ms and 4.8 to 5.5 ms for a
lookup. Those p99s are of each root's mean per module, so they understate the tasks' own. The work
around one task (fetching its input, reporting its end, the round trips to the core) is far larger:
unloaded, a parser task that declines holds its slot 11.1 ms around a 0.38 ms module run, and a
lookup 7.4 ms around a 0.41 ms `analyze` (`docs/measurements/task-cost.md`, *The short answer* and
*A parser task that declines*), about 30 and 18 times the work. That is why parsers and lookups
take about 10 tasks an invocation. The sandbox pool's p99 is 4.0 to 4.1 s, and its tail is
qrcode's (load.md, the same section). Staging measures the duration of an invocation of each
function, cold starts included.

**Requests.** Lambda: $0.20 per million invocations. SQS standard: $0.40 per million requests.

```
invocations a month = tasks a month ÷ tasks per invocation
SQS requests a month ≈ sends + receives + deletes, each per call (a batch call holds up to 10 messages),
                       + the event source mapping's empty polls
```

At production's average of 1,300 module runs a second, a month is about 3.4 billion runs. If each
is one ace-rs task, which isn't known (`0006`, *Not known*), that is about 340 million invocations
at 10 tasks each, about $67 a month in Lambda requests. In SQS, each request made once per 10 tasks
costs about $135 a month; a send, a receive and a delete for each batch of 10 are three such
requests, about $410.

**Network.** A NAT gateway: about $33 a month per availability zone, plus $0.045 per GB. An
interface endpoint: about $7.30 a month per availability zone for each, plus its own per-GB charge.
S3's gateway endpoint has no hourly charge. The lookups' and phishkit's traffic through the NAT is
not measured.

**Postgres.** Aurora provisioned db.r8g.large: $0.276 an hour, about $200 a month an instance.
Serverless v2: $0.12 per ACU-hour, so it is cheaper than one db.r8g.large only below an average of
about 2.3 ACUs. Storage and I/O are extra. 0006's projection from the laptop's per-end costs, about
4.6 Postgres cores at production's average and 15 at its peak, was never loaded near those rates, so
staging sizes the instance.

**Logs.** About $100 to $150 a month in CloudWatch at ace-rs's likely volume, in the Standard class,
plus Firehose's charge for the same bytes.

## Open

- **Scheduled tasks past 30 minutes**, for the owner and the other developer. Several of ace-rs's
  scheduled tasks have timeouts longer than Lambda's 30 minutes: `bucket_gc` 50 minutes,
  `bucket_orphans` and `bucket_verify` 4 hours, and several others 1 hour. In ace3's production logs (aggregates only),
  its matching jobs all finish within 2 minutes, except weekly-cas-orphans, at up to 13.5 minutes, which grows with the
  bucket. ace3's daily-maintenance and daily-rotate-logs ran up to 44 minutes, and ace-rs has no
  equivalent of either. The question is which scheduled tasks can run long, and whether any needs
  Fargate.
- **Phishkit's production frequency and durations**, still to measure. They decide whether its
  Fargate fallback is needed.
- **The YARA ruleset's size** once the detection lists have their own namespace, which decides the
  YARA function's memory and cold start.

Known bugs to fix along the way: #63 (root cleanup can deadlock when two core processes run) and
#61 (an analyst can't add a new observable to an existing alert).
