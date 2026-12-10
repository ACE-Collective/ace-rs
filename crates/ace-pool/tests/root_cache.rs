//! Root-scoped short-lived cache with single-flight in-flight claims (issue #70) through the lease
//! API's `root-cache-claim`, `root-cache-put`, and `root-cache-release` reads
//! (`crates/ace-core/src/reads.md`, *Root cache*).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ace_results::ObservableKind;
use ace_sdk::rate_limits::{RateLimit, Slot};
use ace_sdk::root_cache::{
    CLAIM_READ, MAX_KEY_LEN, MAX_VALUE_BYTES, PUT_READ, RELEASE_READ, RootCacheClaim,
};
use ace_sdk::wire::TaskEnd;
use ace_sdk::{Delay, Lookup, Module, ModuleError, Outcome, TaskContext};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::{self, Core};
use crate::lease_api::{OTHER_TOKEN, lease_one, root_of, status};

const CACHE_MODULE: &str = "test_root_cache_lookup";
const CLOCKS: Duration = Duration::from_millis(50);

mod vendor {
    use super::*;
    use ace_sdk::example::LineStats;

    pub const SEARCH: RateLimit = RateLimit {
        name: "test-cache-vendor:search",
        limit: 4,
        window: Duration::from_secs(60),
        fail_open: false,
    };

    pub struct SharedSearch;

    impl Module for SharedSearch {
        const NAME: &'static str = CACHE_MODULE;
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const RATE_LIMITS: &'static [&'static str] = &[SEARCH.name];
        const USES_ROOT_CACHE: bool = true;
        type Output = LineStats;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(SharedSearch)
        }
    }

    impl Lookup for SharedSearch {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
            let key = "shared-message-search";
            match ctx.root_cache_claim(key, Duration::from_secs(60)).await? {
                RootCacheClaim::Hit(hit) => {
                    if hit.value.as_array().is_some_and(Vec::is_empty) {
                        return Ok(Outcome::Delay(Delay::new(
                            Duration::from_secs(25),
                            Duration::from_secs(3600),
                        )));
                    }
                    Ok(Outcome::Skipped("reused non-empty answer".to_owned()))
                }
                RootCacheClaim::InFlight { wait } => Ok(Outcome::Delay(Delay::new(
                    wait.min(Duration::from_secs(10)),
                    Duration::from_secs(3600),
                ))),
                RootCacheClaim::Claimed => {
                    if let Slot::Wait(wait) = ctx.take_slot(&SEARCH).await? {
                        return Ok(Outcome::Delay(Delay::new(wait, Duration::from_secs(3600))));
                    }
                    ctx.root_cache_put(key, &json!([]), Duration::from_secs(25))
                        .await?;
                    Ok(Outcome::Delay(Delay::new(
                        Duration::from_secs(25),
                        Duration::from_secs(3600),
                    )))
                }
            }
        }
    }
}

async fn cache_core() -> Core {
    let modules = [CACHE_MODULE, "archive"];
    Core::start_configured(
        ace_core::eligibility::Catalog::new([
            ace_sdk::Manifest::lookup::<vendor::SharedSearch>(),
            ace_mod_archive::MANIFEST,
        ]),
        ace_core::modes::Modes::ace3(),
        &modules,
        Duration::from_secs(30),
        |mut config| {
            config.pools.push(ace_core::api::PoolAccess::new(
                "other",
                OTHER_TOKEN,
                modules.iter().map(|m| (*m).to_owned()).collect(),
            ));
            config
        },
    )
    .await
}

/// Creates one root with `values` as `fqdn` observables and enqueues a task of `module` on each.
async fn root_with_siblings(core: &Core, values: &[&str], module: &str) -> Uuid {
    let db = core.test_db.db();
    let root = ace_core::tree::NewRoot::new("analysis");
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &root)
        .await
        .expect("creates");
    for value in values {
        let obs = ace_core::tree::upsert_observable(
            &mut tx,
            root.id,
            &ace_results::NewObservable::new(ObservableKind::Fqdn, *value),
        )
        .await
        .expect("adds")
        .id;
        ace_core::queue::enqueue(&mut tx, root.id, obs, module)
            .await
            .expect("queues");
    }
    tx.commit().await.expect("commits");
    root.id
}

fn context(
    client: &ace_pool::client::LeaseClient,
    root: Uuid,
    task_id: i64,
    value: &str,
) -> TaskContext<()> {
    TaskContext::new::<vendor::SharedSearch>(
        root,
        ace_sdk::Observable::new(ObservableKind::Fqdn, value),
        Arc::new(()),
    )
    .with_task_id(task_id)
    .with_reader(Some(Arc::new(client.reads())))
}

fn claim_req(key: &str, ttl: f64) -> Value {
    json!({"key": key, "claim_ttl_seconds": ttl})
}

fn put_req(key: &str, value: Value, ttl: f64) -> Value {
    json!({"key": key, "value": value, "ttl_seconds": ttl})
}

fn release_req(key: &str) -> Value {
    json!({"key": key})
}

fn assert_remaining(got: f64, expected: f64, elapsed: Duration) {
    assert!(got <= expected, "{got} past {expected}");
    assert!(
        got + (elapsed + CLOCKS).as_secs_f64() >= expected,
        "{got} short of {expected} by more than elapsed {elapsed:?}"
    );
}

#[tokio::test]
async fn root_cache_reads_go_through_the_lease_api_and_refusals_hold() {
    let core = cache_core().await;
    root_of(
        &core,
        ObservableKind::Fqdn,
        &["a.example.com"],
        CACHE_MODULE,
    )
    .await;
    root_of(&core, ObservableKind::Fqdn, &["b.example.com"], "archive").await;

    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("a client");
    let task = lease_one(&client, CACHE_MODULE).await;
    let archive_task = lease_one(&client, "archive").await;

    // Claim -> Put -> Claim (Hit) -> Release (false on stored answer)
    assert_eq!(
        client
            .read(task.id, CLAIM_READ, &claim_req("msg:1", 45.0), false)
            .await
            .expect("claims"),
        json!({"state": "claimed"})
    );
    let started = Instant::now();
    let put_ans = client
        .read(task.id, PUT_READ, &put_req("msg:1", json!([]), 25.0), false)
        .await
        .expect("puts");
    assert!(put_ans["expires_at"].is_string(), "{put_ans}");

    let hit = client
        .read(task.id, CLAIM_READ, &claim_req("msg:1", 45.0), false)
        .await
        .expect("hits");
    assert_eq!(hit["state"], "hit");
    assert_eq!(hit["value"], json!([]));
    assert_remaining(
        hit["remaining_seconds"].as_f64().expect("remaining"),
        25.0,
        started.elapsed(),
    );
    assert_eq!(
        client
            .read(task.id, RELEASE_READ, &release_req("msg:1"), false)
            .await
            .expect("release on stored value"),
        json!({"released": false})
    );

    // Explicit release of an unfulfilled claim returns released=true.
    assert_eq!(
        client
            .read(task.id, CLAIM_READ, &claim_req("msg:2", 45.0), false)
            .await
            .expect("claims msg:2"),
        json!({"state": "claimed"})
    );
    assert_eq!(
        client
            .read(task.id, RELEASE_READ, &release_req("msg:2"), false)
            .await
            .expect("releases msg:2"),
        json!({"released": true})
    );

    // NUL bytes in a put value are sanitized to U+FFFD rather than returning 503.
    let nul_put = client
        .read(
            task.id,
            PUT_READ,
            &put_req("msg:nul", json!({"subject": "hello\0world"}), 25.0),
            false,
        )
        .await
        .expect("puts value containing NUL");
    assert!(nul_put["expires_at"].is_string(), "{nul_put}");
    let nul_hit = client
        .read(task.id, CLAIM_READ, &claim_req("msg:nul", 45.0), false)
        .await
        .expect("reads sanitized value");
    assert_eq!(nul_hit["state"], "hit");
    assert_eq!(nul_hit["value"], json!({"subject": "hello\u{fffd}world"}));

    // 400 on invalid keys, TTLs, oversized payloads, or unknown fields.
    let too_long_key = "k".repeat(MAX_KEY_LEN + 1);
    let oversized_value = json!("x".repeat(MAX_VALUE_BYTES));
    for (read_name, body) in [
        (CLAIM_READ, claim_req("", 10.0)),
        (CLAIM_READ, claim_req("bad\0key", 10.0)),
        (CLAIM_READ, claim_req(&too_long_key, 10.0)),
        (CLAIM_READ, claim_req("ok", 0.0)),
        (CLAIM_READ, claim_req("ok", 3601.0)),
        (
            CLAIM_READ,
            json!({"key": "ok", "claim_ttl_seconds": 10.0, "extra": 1}),
        ),
        (PUT_READ, put_req("", json!([]), 10.0)),
        (PUT_READ, put_req("ok", json!([]), 0.0)),
        (PUT_READ, put_req("ok", json!([]), 86_401.0)),
        (PUT_READ, put_req("ok", oversized_value, 10.0)),
        (RELEASE_READ, release_req("")),
        (RELEASE_READ, json!({"key": "ok", "extra": 1})),
    ] {
        assert_eq!(
            status(&client.read(task.id, read_name, &body, false).await),
            Some(400),
            "{read_name} {body}"
        );
    }

    // 403 for a module that did not declare USES_ROOT_CACHE, on all three reads.
    for (read_name, body) in [
        (CLAIM_READ, claim_req("msg:1", 10.0)),
        (PUT_READ, put_req("msg:1", json!([]), 10.0)),
        (RELEASE_READ, release_req("msg:1")),
    ] {
        assert_eq!(
            status(&client.read(archive_task.id, read_name, &body, false).await),
            Some(403),
            "{read_name}"
        );
    }

    // 401 unknown token, 409 wrong worker, 409 wrong pool, 409 expired lease.
    let unknown =
        ace_pool::client::LeaseClient::new(&core.url, "not-a-token", "w1").expect("client");
    let w2 = client.as_worker("w2");
    let other_pool =
        ace_pool::client::LeaseClient::new(&core.url, OTHER_TOKEN, "w1").expect("client");
    for (read_name, body) in [
        (CLAIM_READ, claim_req("msg:1", 10.0)),
        (PUT_READ, put_req("msg:1", json!([]), 10.0)),
        (RELEASE_READ, release_req("msg:1")),
    ] {
        assert_eq!(
            status(&unknown.read(task.id, read_name, &body, false).await),
            Some(401),
            "{read_name}"
        );
        assert_eq!(
            status(&w2.read(task.id, read_name, &body, false).await),
            Some(409),
            "{read_name}"
        );
        assert_eq!(
            status(&other_pool.read(task.id, read_name, &body, false).await),
            Some(409),
            "{read_name}"
        );
    }

    // Admin replay route works with admin token (even after lease expires) and rejects pool token.
    sqlx::query(
        "UPDATE queue.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(task.id)
    .execute(core.test_db.db().pool())
    .await
    .expect("expires lease");
    assert_eq!(
        status(
            &client
                .read(task.id, CLAIM_READ, &claim_req("msg:1", 10.0), false)
                .await
        ),
        Some(409)
    );
    assert_eq!(
        status(
            &client
                .read(task.id, CLAIM_READ, &claim_req("msg:1", 10.0), true)
                .await
        ),
        Some(401)
    );
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin client");
    let replayed = admin
        .read(task.id, CLAIM_READ, &claim_req("msg:1", 10.0), true)
        .await
        .expect("admin replay succeeds");
    assert_eq!(replayed["state"], "hit");
}

#[tokio::test]
async fn sdk_logs_refusals_and_503_and_maps_lost_lease_to_cancelled() {
    let core = cache_core().await;
    let root = root_of(
        &core,
        ObservableKind::Fqdn,
        &["a.example.com"],
        CACHE_MODULE,
    )
    .await;
    let client =
        ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("client");
    let task = lease_one(&client, CACHE_MODULE).await;
    let ctx = context(&client, root, task.id, "a.example.com");
    let logs = ace_testkit::LogCapture::this_thread();

    // 400 refusal logs ERROR with task and status and returns ModuleError::Other for all 3 methods.
    assert!(matches!(
        ctx.root_cache_claim("", Duration::from_secs(10)).await,
        Err(ModuleError::Other(_))
    ));
    assert!(matches!(
        ctx.root_cache_put("", &json!([]), Duration::from_secs(10))
            .await,
        Err(ModuleError::Other(_))
    ));
    assert!(matches!(
        ctx.root_cache_release("").await,
        Err(ModuleError::Other(_))
    ));
    let text = logs.text();
    for msg in [
        "root cache claim was refused",
        "root cache put was refused",
        "root cache release was refused",
    ] {
        assert!(
            text.lines().any(|line| line.contains(" ERROR ")
                && line.contains(msg)
                && line.contains(&format!("task={}", task.id))
                && line.contains("400")),
            "missing ERROR log for {msg}: {text}"
        );
    }

    // Another worker's context maps 409 LeaseLost to ModuleError::Cancelled.
    let other_ctx = context(&client.as_worker("w2"), root, task.id, "a.example.com");
    assert!(matches!(
        other_ctx
            .root_cache_claim("msg:1", Duration::from_secs(10))
            .await,
        Err(ModuleError::Cancelled)
    ));

    // Database failure returns 503 -> WARN + ModuleError::Unavailable for all 3 methods.
    sqlx::query("ALTER TABLE queue.root_cache RENAME TO root_cache_gone")
        .execute(core.test_db.db().pool())
        .await
        .expect("renames table");
    assert!(matches!(
        ctx.root_cache_claim("msg:1", Duration::from_secs(10)).await,
        Err(ModuleError::Unavailable(_))
    ));
    assert!(matches!(
        ctx.root_cache_put("msg:1", &json!([]), Duration::from_secs(10))
            .await,
        Err(ModuleError::Unavailable(_))
    ));
    assert!(matches!(
        ctx.root_cache_release("msg:1").await,
        Err(ModuleError::Unavailable(_))
    ));
    let text = logs.text();
    for msg in [
        "root cache claim failed because the core is unavailable",
        "root cache put failed because the core is unavailable",
        "root cache release failed because the core is unavailable",
    ] {
        assert!(
            text.lines().any(|line| line.contains(" WARN ")
                && line.contains(msg)
                && line.contains(&format!("task={}", task.id))
                && line.contains("503")),
            "missing WARN log for {msg}: {text}"
        );
    }
}

/// End-to-end scenario from issue #70:
/// 1. Two siblings in one root ask for the same search key concurrently.
/// 2. Sibling 1 claims -> takes 1 rate-limit slot -> calls the vendor.
/// 3. While Sibling 1 is in flight, Sibling 2 sees `InFlight` and delays without taking a slot or
///    calling the vendor.
/// 4. Sibling 1 stores the empty answer for 25s and delays with NO `analysis.results` row.
/// 5. Sibling 2 resumes within 25s, sees `Hit([])`, and delays without taking a slot or calling
///    the vendor.
/// 6. A task in a second root is isolated and makes its own vendor call.
#[tokio::test]
async fn concurrent_siblings_share_in_flight_claim_and_delayed_empty_answer() {
    let core = cache_core().await;
    let root1 = root_with_siblings(
        &core,
        &["delivery1.example.com", "delivery2.example.com"],
        CACHE_MODULE,
    )
    .await;
    let root2 = root_with_siblings(&core, &["other.example.com"], CACHE_MODULE).await;

    let w1 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("w1");
    let w2 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w2").expect("w2");
    let w3 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w3").expect("w3");

    let mut leased = Vec::new();
    for client in [&w1, &w2, &w3] {
        leased.push((client, lease_one(client, CACHE_MODULE).await));
    }
    let mut root1_tasks = Vec::new();
    let mut root2_task = None;
    for (client, task) in leased {
        if task.root == root1 {
            root1_tasks.push((client, task));
        } else {
            assert_eq!(task.root, root2);
            root2_task = Some((client, task));
        }
    }
    assert_eq!(root1_tasks.len(), 2);
    let (c1, t1) = &root1_tasks[0];
    let (c2, t2) = &root1_tasks[1];
    let (c3, t3) = root2_task.expect("root2 task");

    let ctx1 = context(c1, root1, t1.id, &t1.observable.value);
    let ctx2 = context(c2, root1, t2.id, &t2.observable.value);
    let ctx3 = context(c3, root2, t3.id, &t3.observable.value);

    let vendor_calls = Arc::new(AtomicUsize::new(0));

    // Wave 1: Sibling 1 claims and takes 1 rate-limit slot, then is "in flight" at the vendor.
    assert_eq!(
        ctx1.root_cache_claim("shared-message-search", Duration::from_secs(60))
            .await
            .expect("t1 claims"),
        RootCacheClaim::Claimed
    );
    assert_eq!(
        ctx1.take_slot(&vendor::SEARCH).await.expect("slot"),
        Slot::Taken
    );
    vendor_calls.fetch_add(1, Ordering::SeqCst);

    // While Sibling 1 is in flight, Sibling 2 runs the module: sees InFlight and delays without
    // taking a rate-limit slot or calling the vendor.
    let module = vendor::SharedSearch;
    let outcome2 = module.analyze(&ctx2).await.expect("t2 analyzes");
    assert!(matches!(outcome2, Outcome::Delay(_)), "{outcome2:?}");
    let slots_used: i32 =
        sqlx::query_scalar("SELECT cardinality(taken) FROM queue.rate_limits WHERE name = $1")
            .bind(vendor::SEARCH.name)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads rate limit");
    assert_eq!(slots_used, 1);
    assert_eq!(vendor_calls.load(Ordering::SeqCst), 1);

    // Sibling 1 gets an empty vendor answer, stores it for 25s, and ends with Outcome::Delay
    // (leaving NO analysis.results row!).
    ctx1.root_cache_put("shared-message-search", &json!([]), Duration::from_secs(25))
        .await
        .expect("t1 stores empty answer");
    c1.end(
        t1.id,
        &TaskEnd::Delay {
            after_seconds: 25.0,
            state: json!({}),
            scan: None,
            writes: Vec::new(),
        },
    )
    .await
    .expect("t1 delays");
    let results_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM analysis.results WHERE root_id = $1")
            .bind(root1)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("counts results");
    assert_eq!(results_count, 0);

    // Wave 2: Sibling 2 runs again while the 25s empty answer is live -> gets Hit([]) and delays
    // without spending a rate-limit slot!
    let outcome2_again = module.analyze(&ctx2).await.expect("t2 hits cache");
    assert!(
        matches!(outcome2_again, Outcome::Delay(_)),
        "{outcome2_again:?}"
    );
    let slots_used: i32 =
        sqlx::query_scalar("SELECT cardinality(taken) FROM queue.rate_limits WHERE name = $1")
            .bind(vendor::SEARCH.name)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads rate limit");
    assert_eq!(slots_used, 1);

    // Root 2 is isolated: its task gets Claimed and takes its own slot (slots_used becomes 2).
    let outcome3 = module.analyze(&ctx3).await.expect("t3 analyzes root2");
    assert!(matches!(outcome3, Outcome::Delay(_)), "{outcome3:?}");
    let slots_used: i32 =
        sqlx::query_scalar("SELECT cardinality(taken) FROM queue.rate_limits WHERE name = $1")
            .bind(vendor::SEARCH.name)
            .fetch_one(core.test_db.db().pool())
            .await
            .expect("reads rate limit");
    assert_eq!(slots_used, 2);
}

#[tokio::test]
async fn claiming_task_ending_without_put_releases_claim_over_lease_api() {
    let core = cache_core().await;
    let root = root_with_siblings(
        &core,
        &[
            "s1.example.com",
            "s2.example.com",
            "s3.example.com",
            "s4.example.com",
            "s5.example.com",
        ],
        CACHE_MODULE,
    )
    .await;

    let c1 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("w1");
    let c2 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w2").expect("w2");
    let c3 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w3").expect("w3");
    let c4 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w4").expect("w4");
    let c5 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w5").expect("w5");
    let t1 = lease_one(&c1, CACHE_MODULE).await;
    let t2 = lease_one(&c2, CACHE_MODULE).await;
    let t3 = lease_one(&c3, CACHE_MODULE).await;
    let t4 = lease_one(&c4, CACHE_MODULE).await;
    let t5 = lease_one(&c5, CACHE_MODULE).await;

    let ctx1 = context(&c1, root, t1.id, &t1.observable.value);
    let ctx2 = context(&c2, root, t2.id, &t2.observable.value);
    let ctx3 = context(&c3, root, t3.id, &t3.observable.value);
    let ctx4 = context(&c4, root, t4.id, &t4.observable.value);
    let ctx5 = context(&c5, root, t5.id, &t5.observable.value);

    // 1. Sibling 1 claims, then delays without putting (for example, hit a rate limit).
    assert_eq!(
        ctx1.root_cache_claim("msg:42", Duration::from_secs(60))
            .await
            .expect("t1 claims"),
        RootCacheClaim::Claimed
    );
    c1.end(
        t1.id,
        &TaskEnd::Delay {
            after_seconds: 15.0,
            state: json!({}),
            scan: None,
            writes: Vec::new(),
        },
    )
    .await
    .expect("t1 delays");

    // 2. Sibling 2 immediately claims, then fails without putting.
    assert_eq!(
        ctx2.root_cache_claim("msg:42", Duration::from_secs(60))
            .await
            .expect("t2 claims after t1 delayed without put"),
        RootCacheClaim::Claimed
    );
    c2.end(
        t2.id,
        &TaskEnd::Failed {
            error: "vendor 500".to_owned(),
        },
    )
    .await
    .expect("t2 fails");

    // 3. Sibling 3 immediately claims, then ends with Skipped without putting.
    assert_eq!(
        ctx3.root_cache_claim("msg:42", Duration::from_secs(60))
            .await
            .expect("t3 claims after t2 failed without put"),
        RootCacheClaim::Claimed
    );
    c3.end(
        t3.id,
        &TaskEnd::Skipped {
            reason: "nothing to do".to_owned(),
            writes: Vec::new(),
        },
    )
    .await
    .expect("t3 skips");

    // 4. Sibling 4 immediately claims, then ends with Done (result landing through lock_root_for
    //    and finish_storing) without putting.
    assert_eq!(
        ctx4.root_cache_claim("msg:42", Duration::from_secs(60))
            .await
            .expect("t4 claims after t3 skipped without put"),
        RootCacheClaim::Claimed
    );
    let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
        lines: 1,
        longest_line: 1,
        first_line: ace_results::Bytes::from(b"a".to_vec()),
        truncated: false,
    })
    .to_raw()
    .expect("result value");
    c4.end(
        t4.id,
        &TaskEnd::Done {
            result,
            writes: Vec::new(),
            probes: Default::default(),
            keep: true,
            keep_for_seconds: None,
        },
    )
    .await
    .expect("t4 finishes done");

    // 5. Sibling 5 immediately claims after Done released t4's unfulfilled claim.
    assert_eq!(
        ctx5.root_cache_claim("msg:42", Duration::from_secs(60))
            .await
            .expect("t5 claims after t4 ended done without put"),
        RootCacheClaim::Claimed
    );
}

/// Regression test for R1-2: if a task ends or has its lease reaped after `api::read` checks
/// `worker.owned` and before `root_cache::claim` acquires `FOR SHARE` on `analysis.roots`,
/// `claim` must reject with HTTP 409 and write no orphaned in-flight row, while admin replay
/// (`lease_owner = None`) still works on an ended task.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_racing_task_end_or_reap_returns_409_without_orphaned_row() {
    let core = cache_core().await;
    let db = core.test_db.db();
    let root = root_with_siblings(
        &core,
        &["ended.example.com", "reaped.example.com"],
        CACHE_MODULE,
    )
    .await;

    let c1 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("w1");
    let c2 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w2").expect("w2");
    let t1 = lease_one(&c1, CACHE_MODULE).await;
    let t2 = lease_one(&c2, CACHE_MODULE).await;

    let wait_for_lock_waiter = |label: &'static str| async move {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND pid <> pg_backend_pid()
                   AND wait_event_type = 'Lock'",
            )
            .fetch_one(db.pool())
            .await
            .expect("reads pg_stat_activity");
            if waiting >= 1 {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{label} did not reach lock wait within 30s"
            );
            tokio::task::yield_now().await;
        }
    };

    // 1. Task ends (cancelled) while claim waits on FOR SHARE behind a task end's FOR NO KEY UPDATE.
    let mut hold = db.begin().await.expect("begins end hold");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR NO KEY UPDATE")
        .bind(root)
        .fetch_one(hold.conn())
        .await
        .expect("locks root FOR NO KEY UPDATE");

    let claim1 = {
        let c1 = c1.clone();
        let id = t1.id;
        tokio::spawn(async move {
            c1.read(id, CLAIM_READ, &claim_req("race-ended", 60.0), false)
                .await
        })
    };
    wait_for_lock_waiter("claim1").await;

    sqlx::query(
        "UPDATE queue.tasks
         SET state = 'cancelled', lease_owner = NULL, lease_expires_at = NULL
         WHERE id = $1",
    )
    .bind(t1.id)
    .execute(hold.conn())
    .await
    .expect("cancels t1");
    hold.commit().await.expect("commits cancel");

    // hang guard: one lease-API read after releasing the root lock
    let res1 = tokio::time::timeout(Duration::from_secs(30), claim1)
        .await
        .expect("claim1 finishes")
        .expect("claim1 task did not panic");
    assert_eq!(status(&res1), Some(409), "expected 409, got {res1:?}");

    // 2. Task lease expires and is reaped while claim waits on FOR SHARE behind FOR NO KEY UPDATE.
    let mut hold = db.begin().await.expect("begins reap hold");
    sqlx::query("SELECT 1 FROM analysis.roots WHERE id = $1 FOR NO KEY UPDATE")
        .bind(root)
        .fetch_one(hold.conn())
        .await
        .expect("locks root FOR NO KEY UPDATE");

    let claim2 = {
        let c2 = c2.clone();
        let id = t2.id;
        tokio::spawn(async move {
            c2.read(id, CLAIM_READ, &claim_req("race-reaped", 60.0), false)
                .await
        })
    };
    wait_for_lock_waiter("claim2").await;

    sqlx::query(
        "UPDATE queue.tasks
         SET state = 'queued', lease_owner = NULL, lease_expires_at = NULL
         WHERE id = $1",
    )
    .bind(t2.id)
    .execute(hold.conn())
    .await
    .expect("reaps t2");
    hold.commit().await.expect("commits reap");

    // hang guard: one lease-API read after releasing the root lock
    let res2 = tokio::time::timeout(Duration::from_secs(30), claim2)
        .await
        .expect("claim2 finishes")
        .expect("claim2 task did not panic");
    assert_eq!(status(&res2), Some(409), "expected 409, got {res2:?}");

    // Neither raced claim left an orphaned row in queue.root_cache.
    let orphaned: i64 =
        sqlx::query_scalar("SELECT count(*) FROM queue.root_cache WHERE root_id = $1")
            .bind(root)
            .fetch_one(db.pool())
            .await
            .expect("counts root_cache");
    assert_eq!(orphaned, 0);

    // Admin replay (lease_owner = None) still succeeds on the ended task.
    let admin = ace_pool::client::LeaseClient::new(&core.url, common::ADMIN_TOKEN, "replay")
        .expect("admin client");
    let replayed = admin
        .read(
            t1.id,
            CLAIM_READ,
            &claim_req("replay-after-end", 60.0),
            true,
        )
        .await
        .expect("admin replay succeeds on ended task");
    assert_eq!(replayed, json!({"state": "claimed"}));
}

/// Regression test for R1-5: `TaskContext::root_cache_release` returns `Ok(true)` when releasing
/// this task's active in-flight claim, and `Ok(false)` when no claim exists, when another sibling
/// owns the claim, or when the key holds a stored answer.
#[tokio::test]
async fn sdk_root_cache_release_reports_true_for_own_claim_and_false_otherwise() {
    let core = cache_core().await;
    let root = root_with_siblings(&core, &["a.example.com", "b.example.com"], CACHE_MODULE).await;

    let c1 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w1").expect("w1");
    let c2 = ace_pool::client::LeaseClient::new(&core.url, common::TOKEN, "w2").expect("w2");
    let t1 = lease_one(&c1, CACHE_MODULE).await;
    let t2 = lease_one(&c2, CACHE_MODULE).await;
    let ctx1 = context(&c1, root, t1.id, &t1.observable.value);
    let ctx2 = context(&c2, root, t2.id, &t2.observable.value);

    // Absent key returns Ok(false).
    assert!(
        !ctx1
            .root_cache_release("msg:missing")
            .await
            .expect("release absent")
    );

    // Active claim: sibling gets Ok(false); owning task gets Ok(true), then Ok(false) on repeat.
    assert_eq!(
        ctx1.root_cache_claim("msg:active", Duration::from_secs(45))
            .await
            .expect("t1 claims"),
        RootCacheClaim::Claimed
    );
    assert!(
        !ctx2
            .root_cache_release("msg:active")
            .await
            .expect("sibling cannot release")
    );
    assert!(
        ctx1.root_cache_release("msg:active")
            .await
            .expect("owner releases")
    );
    assert!(
        !ctx1
            .root_cache_release("msg:active")
            .await
            .expect("second release is false")
    );
    // Sibling can immediately claim after owner released.
    assert_eq!(
        ctx2.root_cache_claim("msg:active", Duration::from_secs(45))
            .await
            .expect("t2 claims after release"),
        RootCacheClaim::Claimed
    );

    // Stored answer returns Ok(false) and stays cached.
    ctx2.root_cache_put("msg:active", &json!({"ok": true}), Duration::from_secs(45))
        .await
        .expect("t2 puts");
    assert!(
        !ctx2
            .root_cache_release("msg:active")
            .await
            .expect("stored answer is not released")
    );
    assert!(matches!(
        ctx1.root_cache_claim("msg:active", Duration::from_secs(45))
            .await
            .expect("hit stays cached"),
        RootCacheClaim::Hit(hit) if hit.value == json!({"ok": true})
    ));
}
