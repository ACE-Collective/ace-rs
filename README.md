# ace-rs

ace-rs is a rebuild of the Analysis Correlation Engine in Rust. It keeps
[ace3](https://github.com/ACE-Collective/ace3)'s functionality and changes the language and
the design underneath it. ace3 continues [the ACE project from 2014](https://github.com/ace-ecosystem/ACE).

For now ace-rs is preparing for its first shadow deployment:

- Locally it runs on one machine beside ace3 (Postgres 18, AWS Emulator and Lambda handler
  containers), and ace3 sends it nothing.
- It's checked by running the same sample files through both systems and comparing the analysis
  trees.
- AWS deployment is built ([docs/decisions/0007-aws-deployment.md](docs/decisions/0007-aws-deployment.md),
  [deploy/aws/](deploy/aws/README.md)); moving data out of ace3 and production cutover wait until
  staging shadow testing completes.
- Until then, expect breaking changes and no migrations between versions.

- [DESIGN.md](DESIGN.md) is the design: what to build and why.
- [PLAN.md](PLAN.md) breaks it into steps, each with the check that shows it's done, and records
  the decisions made along the way.
- [docs/decisions/](docs/decisions/) holds the larger decisions (including
  [0007-aws-deployment.md](docs/decisions/0007-aws-deployment.md)), and
  [docs/measurements/](docs/measurements/) the numbers behind them.
- [deploy/aws/](deploy/aws/README.md) is the generic AWS Terraform module a site's repository
  instantiates.
- [docs/root-analysis.html](docs/root-analysis.html) explains, with diagrams, how ace3's worker per
  root differs from ace-rs's task queue: per-root time, throughput, costs, and AWS Lambda.

## Quick setup

```bash
docker compose up -d --build
```

The first build compiles the whole workspace and takes a while. The Compose stack mirrors the AWS
topology locally: PostgreSQL 18, AWS Emulator (`aws`, providing S3, SQS, EventBridge, Secrets
Manager and CloudWatch Logs), `lambda-bridge` (serving the Lambda Runtime API from SQS), split
`core` and `ace` (web/API) services, the EventBridge `scheduler` and Lambda-mode pools. ace-rs
makes no default account, so make the first user yourself. It prints a generated password once:

```bash
docker compose exec ace ace user create-first analyst
```

Then open [http://127.0.0.1:7443](http://127.0.0.1:7443) and log in as **analyst**.

Use `ace user create-key NAME --grant alert:create` to make an API key. The JSON API's OpenAPI
document is [crates/ace-api/openapi.json](crates/ace-api/openapi.json).

The site's config is a small YAML overlay, [docker/site/overlay.yaml](docker/site/overlay.yaml).
Set `ACE_RS_SITE` to use another directory. Set `ACE_RS_SIGNATURES` to a signatures checkout to
build YARA rulesets from it.

### macOS file descriptor limit

macOS defaults `kern.maxfiles` to `65535`. Because Docker's virtiofs file server opens host file
descriptors for bind-mounted workspace files, concurrent Cargo builds or `nextest` runs can
exhaust that ceiling and fail with `Too many open files in system` (`ENFILE`).

Run this once on a macOS host to raise `kern.maxfiles` and `kern.maxfilesperproc` to `524288`
immediately and persist the setting across reboots in `/Library/LaunchDaemons/limit.maxfiles.plist`
(prompts for `sudo`):

```bash
make host-setup
```

Run `tools/setup-macos-maxfiles --check` to inspect the current limit without making changes.

### Parallel Cargo target slots

`tools/dev-build-slot` dynamically scales parallel Cargo target slots (`ACE_RS_BUILD_SLOTS=auto` by
default) based on Docker's free VM disk (`docker run --rm alpine:3.24.2 df -h /`) and `dev`'s
container memory limit (`ACE_RS_DEV_MEM_LIMIT`, 12 GB by default = up to 2 slots; override with
`ACE_RS_BUILD_SLOTS_MAX` or an explicit `ACE_RS_BUILD_SLOTS=1|2`).

- Slot 0 is `/workspace/target` itself so switching back to 1 slot never duplicates a base target
  directory. Additional slots live in `/workspace/target/slot-1`, `slot-2`, etc. and share `/sccache`.
- Opening a new slot requires `ACE_RS_BUILD_SLOT_RESERVE_GB` (20 GB) + `ACE_RS_BUILD_SLOT_SIZE_GB`
  (20 GB) free. Already-populated slots stay active down to the 20 GB reserve, and idle extra slots
  are reclaimed automatically if free disk drops below the reserve.
- After acquiring a slot's exclusive lock, `tools/dev-build-slot` empties that slot's `debug/` or
  `release/` directory if it exceeds `ACE_RS_TARGET_CAP_GB` (default `20` GB, matching `Makefile`'s
  `TARGET_CAP_GB`; set `0` to disable), so `/factory` and `/ace-review` runs cannot grow `target/`
  without bound.

### Running a hunt by hand

`ace hunt execute TYPE:NAME` runs one hunt of the signatures checkout once, as ace3's does, with
the hunter's configuration and credentials. It runs whether the hunt is enabled or scheduled for
this instance or not, prints what it would submit, and writes nothing of the hunt's state. Run it
in the `hunter` service, which the stack doesn't start:

```bash
ACE_RS_SIGNATURES=../signatures docker compose run --rm hunter \
  ace hunt execute splunk:my_hunt -s 11/01/2026:00:00:00 -e 11/01/2026:06:00:00 -d
```

`-v` prints the events behind each submission, `--json-dir DIR` saves them, and
`--submit-alerts-local` makes each submission an alert on this stack. The hunter's configuration
is [docker/site/hunter.json](docker/site/hunter.json) unless `ACE_RS_HUNTER_CONFIG` names another
file. `docker compose --profile hunter up -d hunter` runs the hunts on their schedules.

### Running beside ace3

ace-rs's stack can run on the same machine as ace3's:

- **Compose project:** `ace-rs`.
- **Images:** all named `ace-rs-*`.
- **Variables:** every one starts with `ACE_RS_`, so a shell that exports ace3's `ACE_*`
  variables doesn't change ace-rs.
- **Host ports:** ace-rs fixes one, `ACE_RS_PORT_HTTPS` (default 7443). Everything else publishes
  on ephemeral ports bound to `127.0.0.1`.

`bin/check-coexistence` checks the Compose file against these rules. PLAN.md's *Running beside
ace3* has the full list.

### Applying a release's database migrations

Core migrates automatically unless you set `ACE_RS_MIGRATION_MODE=verify`.
Use [the database migration guide](docs/database-migrations.md) to inspect a
release, run its migrations separately and verify service permissions.

### Moving the database to a new major version

The stack's Postgres image (`docker/postgres`) keeps each major version's data in a directory of its
own on the `postgres-data` volume, `/var/lib/postgresql/<major>/docker`, and another major version's
image refuses to start while a different version's cluster is still there. So every clone with a dev
volume moves it once after pulling a change that changes the major version, by a dump and a restore.
For 19 to 18 (PLAN.md 8.1), from the checkout's root, with the dump and counts in the git-ignored `local/`:

```bash
docker compose stop                       # every service, so nothing writes after the dump
docker compose start postgres             # the existing container, still on 19 (`up` would recreate it on 18)
docker compose exec -T postgres sh -c 'pg_dumpall -U "$POSTGRES_USER"' > local/pg19.sql
grep -c 'PostgreSQL database cluster dump complete' local/pg19.sql          # 1
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -v ON_ERROR_STOP=1' \
    < tools/postgres/counts.sql > local/counts-19.txt
docker compose stop postgres
docker run --rm -v ace-rs_postgres-data:/var/lib/postgresql alpine:3.24.2 \
    mv /var/lib/postgresql/19/docker /var/lib/postgresql/19/docker-before-18
docker compose up -d --build --wait postgres   # 18, on an empty cluster
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE $POSTGRES_DB"'
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres -q' \
    < local/pg19.sql > local/restore.out 2> local/restore.err
cat local/restore.err                     # only: ERROR:  role "ace_rs" already exists
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -v ON_ERROR_STOP=1' \
    < tools/postgres/counts.sql > local/counts-18.txt
diff local/counts-19.txt local/counts-18.txt   # no output
docker compose up -d
```

If the stack was already brought up after the pull, its postgres container is on 18 and restarts in a
loop, and `start` doesn't reach 19. After `docker compose stop`, run the old image on the volume
instead, and wait until it takes connections:

```bash
docker run -d --name pg19 -e POSTGRES_USER=ace_rs -e POSTGRES_DB=ace_rs -e POSTGRES_PASSWORD=unused \
    -v ace-rs_postgres-data:/var/lib/postgresql ace-rs-postgres:19.0-pgvector0.8.7
until docker exec pg19 pg_isready -U ace_rs; do sleep 1; done
```

A clone that sets `ACE_RS_POSTGRES_USER` or `ACE_RS_POSTGRES_DB` gives its own values there. Take the
dump and the counts with `docker exec -i pg19` in place of `docker compose exec -T postgres`, then
`docker stop pg19 && docker rm pg19` (a clean shutdown) before moving 19's directory.

The one error is the bootstrap role, which the new cluster already has. The test template databases
aren't in the dump (they take no connections); the tests make them again. A site's stack does the
same with its own project's volume, `<project>_postgres-data`. Keep the dump and the old cluster in
`19/docker-before-18` until the new one has been used for a while.

To go back to the previous major version, put the change's files back first (`compose.yaml`,
`docker/postgres/Dockerfile` and `.sqlx/`), `docker compose stop`, swap the saved cluster directory
back into place on the volume and move the newer cluster aside, then `docker compose up -d --build`.
The `.sqlx/` data moves with the server version, since `make check` compares it with the server's
answers, and 18's nullability metadata differs from 19's on two left-joined columns.

## Testing

The checks and tests run in the Compose stack's dev container, with its Postgres and AWS Emulator
(`aws`). There is no CI for now: run them before a push. When changing [deploy/aws/](deploy/aws/),
also run `terraform fmt -check -recursive`, `terraform validate` and `terraform test` there.

```bash
make quick      # make test's checks on the crates a change touches and the tests of their dependents,
                # and the wall-clock check on the changed files
make test       # formatting, clippy, the sqlx, layering and wall-clock checks, then every crate's tests
make e2e        # the end-to-end test: the sample set through the stack, compared with ace3's trees
make test-all   # make test, then make e2e: the full run
make coverage   # every crate's tests with coverage, reported in coverage/html/index.html
make help       # the other targets
```

While changing something, run part of the end-to-end test, on images made from release binaries
the dev container builds (`make prebuilt`), which recompile only what changed:

```bash
make e2e PREBUILT=1 ARGS="--only gui,browser"        # some of the scenario checks
make e2e PREBUILT=1 ARGS="--modules pdf_link_text"   # the samples that reach these modules
make e2e PREBUILT=1 ARGS="--crates ace-mod-pdf"      # the samples that reach these crates' modules
make e2e PREBUILT=1 ARGS="--changed"                 # the samples your uncommitted changes reach
```

`tests/e2e/run`'s usage lists the checks. Over a selection of samples the threshold holds over those
samples, but a row of `differences.md` that matched nothing isn't checked. `make test-all`, with
every check, the whole sample set and the images built from source, is the full run.

`make e2e` needs an ace3 checkout at `../ace3`. `make coverage` builds a separate instrumented
copy of every test program, which peaks at about 23 GB on Docker's disk, and refuses to start with
less than 35 GB free there.

A site's own workspace, which builds its binaries from these crates, can build against this
checkout's working tree while you change both: see the site workspace's README (`make live`).

## Why Rust, Postgres and the rest

This is a short version of [DESIGN.md](DESIGN.md).

### The design matters more than the language

Of the 43 ace3 issues labeled `design flaw`, nine come from how Python starts processes and
imports modules: forking processes that already run threads, imports that do registration work,
core and web code importing each other, and no stop signal a module can pass to a blocking call.
The other 34 would follow ACE into any language. Most of the gain comes from the design changes
below, and most of those could be made in Python too.

### Why Rust

Models write the code and people review it. So how long a person takes to learn a language counts
for little, and what the compiler checks on every change counts for more. Rust's compiler enforces
several of ACE's engineering rules:

- **An ignored error fails the build.** `Result` is `#[must_use]`, and the workspace denies
  dropping one.
- **New cases can't be missed.** A new task state or observable kind fails the build at every
  `match` that doesn't handle it.
- **No null.** A missing value is an `Option`, which the code must handle before using it.
- **A panic stays in its task.** It ends that tokio task, and the process keeps serving.
- **Transactions are values.** `commit` consumes the transaction and dropping it rolls back, so
  a stuck session after a failed commit can't be written. Data races are compile errors.
- **Layering is checked.** Cargo rejects cycles between crates, and `ace-layering` keeps the
  API, GUI and search crates off analyzer crates.

What Rust costs:

- **Build time.** A build from scratch takes minutes.
- **Async mistakes.** Async Rust is where models and reviewers make the most mistakes,
  cancellation especially. So async stays at the edges, and parsers stay synchronous in their own
  processes.
- **No vendor SDKs.** Few vendors publish Rust SDKs, so those clients are written from the APIs'
  docs.
- **Reading during an incident.** Rust is harder to read under pressure. Tracing spans that carry
  the alert, observable and module on every log line make up for part of that.

### Why Postgres and a bucket, and nothing else that holds state

ace3 keeps state in four MySQL databases, a read replica, Redis, RabbitMQ, Qdrant and node-local
storage directories. ace-rs keeps it in Postgres and an S3-compatible bucket.

Postgres over MySQL, for four things ace3 works around:

- **Transactional DDL.** A failed migration rolls back instead of leaving half a schema.
- **`LISTEN/NOTIFY`.** The core wakes when there's work and dispatches to SQS, so nothing polls
  Postgres in a tight loop.
- **JSONB with GIN indexes.** Queries can reach into analysis details.
- **Template databases.** Each test copies a migrated, seeded database instead of running
  migrations.

Migrations are plain SQL files, and sqlx checks every query against the migrated schema at build
time. There are no ORM models, so nothing can drift from the schema.

File bytes go into a content-addressed bucket: AWS Emulator's S3 in the dev stack, S3 on AWS. Any node
can serve any alert's files, so node-to-node transfers go away.

Whether search moves from Qdrant to pgvector and Postgres full-text search hasn't been decided.
[docs/decisions/0002-search-index.md](docs/decisions/0002-search-index.md) has the comparison
so far.

### The rest of the design

- **One durable queue.** The analysis tree is rows in Postgres, and every module run is a task.
  The core dispatches queued task IDs to per-function SQS queues (with `DelaySeconds` for delays up
  to 15 minutes and Postgres `run_after` released by the scheduler tick for longer ones); Lambda
  consumers claim by ID (`FOR UPDATE`) and hold a lease. If a worker crashes, its lease expires and
  the task runs again. Modules for one alert run in parallel on different workers, so the per-alert
  lock goes away.
- **A versioned result schema.** Each analysis type's details are a Rust type in `ace-results`,
  checked when written, with bytes kept as bytes. The API, GUI and search read results without
  loading any analyzer code.
- **Pools on Lambda.** Each pool is an arm64 container image. Network lookups run concurrent async
  tasks per SQS batch; parsers and sandbox tools run a fresh child process per task under rlimits
  (`RLIMIT_NPROC=0`) inside Lambda's microVM, isolated in a peered VPC with a bucket-locked S3
  gateway endpoint, a Route 53 Resolver DNS Firewall, a log-only IAM role and per-task report
  tokens (standalone non-Lambda pools still use Landlock and seccomp).
- **YARA on yara-x.** ACE's two scanner layers, `yara_scanner_v2` and ACE's meta directives, are
  ported to Rust in `ace-yara`, over VirusTotal's yara-x.
- **A GUI of server-rendered HTML.** askama templates, checked at build time, with Datastar for
  live updates as results arrive. There's no npm dependency tree.
- **Site integrations as crates.** A site's integrations live in their own repository and are
  linked into its binaries at build time by `ace-app`, instead of being loaded as Python packages
  at run time.
- **AWS in production, Compose locally.** Production deploys through [deploy/aws/](deploy/aws/README.md)
  (Aurora PostgreSQL 18, S3, SQS, Secrets Manager, Fargate for `core` and `web`/API, arm64
  container-image Lambdas for pools, actions, collectors, hunts and the scheduler tick). Docker
  Compose runs the same architecture locally against AWS Emulator.

### Alternatives considered

- **Go:** fast builds, easier to read in an incident, a proven Postgres queue. Its compiler checks
  less: errors can be dropped, there are no sum types, nil exists, and an unrecovered panic in any
  goroutine kills the process.
- **Python, rebuilt with this design:** gets most of the design's value, but keeps the fork,
  import-cost and cancellation problems, and no compiler checks a model's changes.
- **Elixir/OTP:** supervisors and timeouts fit ACE's uptime rules, at the cost of reaching
  Python and native parsers through ports.
- **Temporal:** one more stateful cluster, a history cap a large email alert could hit, and a tree
  that isn't in tables you can query.
- **A React GUI:** a second language, an npm dependency tree, and client state to merge live
  updates into.
- **Kubernetes:** per-task cgroups and autoscaling on queue depth, which at ACE's volume aren't
  worth running a cluster for; AWS Lambda + Fargate ([0007](docs/decisions/0007-aws-deployment.md))
  gives per-task microVM isolation and SQS-driven scaling without managing a cluster.

## Malware

[samples/](samples/) holds ace3's live malware samples, which the comparison with ace3 runs
through both systems. Keep this in mind on a machine with antivirus.

## License

ace-rs is licensed under the Apache License 2.0 ([LICENSE](LICENSE)). [vendor/](vendor/) holds source from other
projects that ace-rs builds and ships under their own licenses, which aren't necessarily
ace-rs's. See [vendor/README.md](vendor/README.md).
