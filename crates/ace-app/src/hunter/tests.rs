//! The Done check of PLAN.md 6.4 for Splunk: the hunts in `tools/ace3/hunts/query/hunts`, run at the
//! ticks in `runs.yaml` against ace3's recorded exchanges with `fake_splunk.py`, make the same
//! submissions ace3's hunter made (`tools/ace3/hunts/reference/query.json`, from `make-query-hunts`),
//! send the same job forms, skip the same ticks and leave the same state. A difference in a submission
//! is accepted only where `tools/ace3/hunts/differences.md` lists it, in its set `query`, whose Hunts
//! column is `<hunt file> tick <n>`.
//!
//! PLAN.md 6.5: each tick that ran is recorded as `ace hunter` records it (`run_of`, then
//! `Service::record_hunt_run`) in a test database, and its suppression rows are the decisions ace3
//! made that tick: each group `record_suppressed` was handed, and each staged submission ace3's
//! `DuplicateSubmissionFilter` dropped. Each row points at the root of the earlier hit, and every other
//! submission is a root with no row.
//!
//! PLAN.md 6.6: the `correlated*.yaml` cases correlate their rows with ace3's engine, their
//! queries going to the same fake through ace3's `SplunkQuerySource`. Their job forms match ace3's,
//! the correlation's included, and their submissions carry ace3's trace, original rows and
//! provenance, with the rows `differences.md` gives. The cases of ace3's `test_sources_loader.py`
//! and `test_splunk_source.py`, and `test_command_types.py`'s `TestLoadCommandTypesFromConfig`, are
//! at the end: ace3 builds its sources and command types from classes its configuration names, and
//! ace-rs's hunter builds its sources from its own configuration and takes its command types from the
//! binary (`App::command_type`).

use std::path::{Path, PathBuf};

use ace_hunt::normal::{Difference, classify, parse_rows};
use ace_hunt::query::isoformat;
use ace_hunt::query::schedule::State;
use ace_sdk::{Secret, Secrets};
use ace_testkit::replay::HttpReplay;
use chrono::{DateTime, Utc};
use serde_json::{Value as Json, json};

use super::*;

fn tools() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/ace3/hunts")
}

/// The cases' hunts, copied with `$QUERIES` pointing at their query files, as ace3's run did.
fn copy_hunts(into: &Path) -> PathBuf {
    let from = tools().join("query/hunts");
    let to = into.join("hunts");
    let queries = to.join("queries");
    for entry in walk(&from) {
        let relative = entry.strip_prefix(&from).expect("under the hunts");
        let target = to.join(relative);
        std::fs::create_dir_all(target.parent().expect("a parent")).expect("a directory");
        let text = std::fs::read_to_string(&entry).expect("a case file");
        let text = if entry.extension().is_some_and(|e| e == "yaml") {
            text.replace("$QUERIES", &queries.to_string_lossy())
        } else {
            text
        };
        std::fs::write(&target, text).expect("written");
    }
    to
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("a directory").flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}

/// One tick's exchanges as an `HttpReplay` recording.
fn recording(dir: &Path, exchanges: &[Json]) {
    std::fs::create_dir_all(dir).expect("a directory");
    let mut recorded = Vec::new();
    for (i, exchange) in exchanges.iter().enumerate() {
        let body_file = format!("{i:03}.body");
        std::fs::write(
            dir.join(&body_file),
            exchange["body"].as_str().unwrap_or_default(),
        )
        .expect("written");
        recorded.push(json!({
            "method": exchange["method"],
            "url": exchange["url"],
            "status": exchange["status"],
            "response_headers": {"Content-Type": exchange["content_type"]},
            "body_file": body_file,
        }));
    }
    std::fs::write(
        dir.join("http.json"),
        json!({"exchanges": recorded}).to_string(),
    )
    .expect("written");
}

fn config(signatures: &Path, instance_type: &str) -> HunterConfig {
    HunterConfig {
        signatures: signatures.to_owned(),
        rule_dirs: BTreeMap::from([("splunk".to_owned(), vec![PathBuf::from(".")])]),
        instance_type: instance_type.to_owned(),
        tick_seconds: 1,
        reload_seconds: 60,
        poll_seconds: 0.0,
        concurrency: 1,
        correlation_cache_bytes: 1 << 20,
        scripts: BTreeMap::new(),
    }
}

/// The overlay's two Splunk instances at `base_url` (PLAN.md decision 41): `default`, in GMT, and
/// `eastern`, in New York's time, each logging in as ace-rs with its password under ace3's secret
/// name, `splunk_<instance>_password`.
fn splunk_connections(base_url: &str) -> Json {
    let instance = |name: &str, timezone: &str| {
        json!({
            "type": "splunk",
            "settings": {
                "host": "127.0.0.1",
                "base_url": base_url,
                "username": "ace-rs",
                "timezone": timezone,
                "request_timeout_seconds": 10,
            },
            "secrets": {"password": format!("splunk_{name}_password")},
        })
    };
    json!({
        "connections": {
            "default": instance("default", "GMT"),
            "eastern": instance("eastern", "America/New_York"),
        },
        "secrets": {
            "splunk_default_password": "env:ACE_RS_TEST_UNSET",
            "splunk_eastern_password": "env:ACE_RS_TEST_UNSET",
        },
    })
}

fn splunk_overlay(base_url: &str) -> ace_sdk::Overlay {
    ace_sdk::Overlay::from_yaml(&splunk_connections(base_url).to_string()).expect("an overlay")
}

fn secrets() -> Secrets {
    let mut secrets = Secrets::new();
    for name in ["default", "eastern"] {
        secrets = secrets.with(
            format!("splunk_{name}_password"),
            Secret::new("ace-rs-fake-password".to_owned()),
        );
    }
    secrets
}

fn time(value: Option<DateTime<Utc>>) -> Json {
    value.map_or(Json::Null, |t| json!(isoformat(&t)))
}

fn state_json(state: &State) -> Json {
    json!({
        "last_executed_time": time(state.last_executed_time),
        "last_end_time": time(state.last_end_time),
        "last_alert_time": time(state.last_alert_time),
        "last_alert_times": state.last_alert_times.iter().map(|(k, v)| (k.clone(), json!(isoformat(v)))).collect::<serde_json::Map<_, _>>(),
    })
}

fn ace_rs_submission(submission: &ace_hunt::query::Submission) -> Json {
    let mut value = serde_json::to_value(submission).expect("JSON");
    value.as_object_mut().expect("an object").remove("files");
    value
}

/// Where two values differ, by the JSON pointer of each difference.
fn diff(ace3: &Json, ace_rs: &Json, hunt: &str, pointer: &str, out: &mut Vec<Difference>) {
    match (ace3, ace_rs) {
        (Json::Object(a), Json::Object(b)) => {
            for key in a.keys().chain(b.keys().filter(|k| !a.contains_key(*k))) {
                let next = format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1"));
                match (a.get(key), b.get(key)) {
                    (Some(x), Some(y)) => diff(x, y, hunt, &next, out),
                    (x, y) => out.push(Difference {
                        hunt: hunt.to_owned(),
                        pointer: next,
                        ace3: x.cloned(),
                        ace_rs: y.cloned(),
                    }),
                }
            }
        }
        (Json::Array(a), Json::Array(b)) if a.len() == b.len() => {
            for (i, (x, y)) in a.iter().zip(b).enumerate() {
                diff(x, y, hunt, &format!("{pointer}/{i}"), out);
            }
        }
        (a, b) if a != b => out.push(Difference {
            hunt: hunt.to_owned(),
            pointer: pointer.to_owned(),
            ace3: Some(a.clone()),
            ace_rs: Some(b.clone()),
        }),
        _ => {}
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cases_submit_as_ace3_s_hunter_does() {
    let reference: Json = serde_json::from_str(
        &std::fs::read_to_string(tools().join("reference/query.json"))
            .expect("make-query-hunts' output"),
    )
    .expect("JSON");
    let instance_type = reference["instance_type"]
        .as_str()
        .expect("an instance type");
    let work = tempfile::tempdir().expect("a directory");
    let hunts = copy_hunts(work.path());
    let mut differences = Vec::new();
    let mut compared = 0;
    let recorder = Recorder::new().await;
    let mut decisions = 0;
    let mut reasons = std::collections::BTreeSet::new();
    for (name, ticks) in reference["cases"].as_object().expect("cases") {
        let hunt = ace_hunt::load_hunt(
            &hunts.join(name),
            &ace_hunt::types::Splunk::default(),
            &LoadOptions::default(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        recorder.loaded(&hunt, name).await;
        let mut state = State::default();
        // the root each dedup key and each group's alert points to, as ace3's decisions say
        let mut made: BTreeMap<String, (uuid::Uuid, DateTime<Utc>)> = BTreeMap::new();
        let mut groups: BTreeMap<String, uuid::Uuid> = BTreeMap::new();
        for (i, tick) in ticks.as_array().expect("ticks").iter().enumerate() {
            let label = format!("{name} tick {i}");
            let now = DateTime::parse_from_rfc3339(tick["now"].as_str().expect("a time"))
                .expect("a time")
                .with_timezone(&Utc);
            let exchanges = tick["exchanges"].as_array().cloned().unwrap_or_default();
            let dir = work.path().join(format!("http/{name}/{i}"));
            recording(&dir, &exchanges);
            let replay = HttpReplay::start(&dir, &[]).await.expect("the replay");
            let hunter = Hunter::new(
                config(&hunts, instance_type),
                &secrets(),
                &splunk_overlay(&replay.local_url("https://127.0.0.1:8089")),
            )
            .expect("a hunter")
            .with_home(work.path().to_owned());
            let ran = hunter
                .tick(&hunt, &state, "unknown", now, &CancellationToken::new())
                .await;
            assert_eq!(ran.error, None, "{label}");
            assert_eq!(
                ran.skipped.as_deref(),
                tick["skipped"].as_str(),
                "{label}: skipped"
            );
            if ran.skipped.is_none() {
                // the job's form, which holds the search and its window
                let sent: Vec<String> = replay
                    .requests()
                    .into_iter()
                    .filter(|r| r.method == "POST" && r.url.ends_with("/jobs/"))
                    .map(|r| String::from_utf8_lossy(&r.body).into_owned())
                    .collect();
                let recorded: Vec<String> = exchanges
                    .iter()
                    .filter(|e| {
                        e["method"] == "POST"
                            && e["url"].as_str().is_some_and(|u| u.ends_with("/jobs/"))
                    })
                    .map(|e| e["request_body"].as_str().unwrap_or_default().to_owned())
                    .collect();
                assert_eq!(sent, recorded, "{label}: the job's form");
                assert!(
                    replay.unmatched().is_empty(),
                    "{label}: {:?}",
                    replay.unmatched()
                );
                let ace3: Vec<Json> = tick["submissions"].as_array().expect("submissions").clone();
                let ace_rs: Vec<Json> = ran
                    .processed
                    .submissions
                    .iter()
                    .map(ace_rs_submission)
                    .collect();
                diff(
                    &json!(ace3),
                    &json!(ace_rs),
                    &label,
                    "/submissions",
                    &mut differences,
                );
                compared += ace3.len();

                let run = run_of(&hunt, to_service(&state), &ran, now);
                let recorded = recorder
                    .service
                    .record_hunt_run(&recorder.actor, &recorder.bucket, &run)
                    .await
                    .unwrap_or_else(|e| panic!("{label}: {e}"));
                let duplicates: Vec<usize> = tick["duplicates"]
                    .as_array()
                    .expect("duplicates")
                    .iter()
                    .map(|d| usize::try_from(d.as_u64().expect("an index")).expect("an index"))
                    .collect();
                let mut expected = Vec::new();
                for group in tick["suppressed"].as_array().expect("suppressed") {
                    let key = query::group_key(&group["group_value"]);
                    expected.push(json!({
                        "reason": "group",
                        "key": key,
                        "group_value": group["group_value"],
                        "description": group["description"],
                        "event_time": group["event_time"],
                        "window_start": group["window_start"],
                        "window_end": group["window_end"],
                        "cause_root": groups.get(&key).map(ToString::to_string),
                    }));
                }
                let tracks_groups =
                    hunt.config.group_by.is_some() && schedule::suppression(&hunt.config).is_some();
                let mut roots = recorded.roots.iter();
                for (index, submission) in ace3.iter().enumerate() {
                    let key = submission["key"].as_str().map(str::to_owned);
                    let root = if duplicates.contains(&index) {
                        let key = key.clone().expect("a duplicate has a key");
                        let (cause, since) = made[&key];
                        expected.push(json!({
                            "reason": "duplicate",
                            "key": key,
                            "group_value": submission["group_value"],
                            "description": submission["description"],
                            "event_time": submission["event_time"],
                            "window_start": isoformat(&since),
                            "window_end": isoformat(&(since + ace_service::DEDUP_KEY_LIFETIME)),
                            "cause_root": cause.to_string(),
                        }));
                        cause
                    } else {
                        let root = *roots
                            .next()
                            .unwrap_or_else(|| panic!("{label}: too few roots"));
                        if let Some(key) = key {
                            made.insert(key, (root, now));
                        }
                        root
                    };
                    if tracks_groups && !submission["group_value"].is_null() {
                        groups.insert(query::group_key(&submission["group_value"]), root);
                    }
                }
                assert!(roots.next().is_none(), "{label}: a root ace3 didn't make");
                let rows = recorder.rows(&hunt, &recorded.suppressions).await;
                assert_eq!(rows, expected, "{label}: the suppression rows");
                decisions += rows.len();
                reasons.extend(rows.iter().map(|r| r["reason"].to_string()));
            }
            assert_eq!(
                state_json(&ran.state),
                tick["state"],
                "{label}: the state after"
            );
            state = ran.state;
        }
    }
    let rows = parse_rows(
        &std::fs::read_to_string(tools().join("differences.md")).expect("differences.md"),
        "query",
    );
    let report = classify(differences, &rows);
    let unexplained: Vec<String> = report
        .unexplained
        .iter()
        .map(|d| {
            format!(
                "{} {}: ace3 {:?} ace-rs {:?}",
                d.hunt, d.pointer, d.ace3, d.ace_rs
            )
        })
        .collect();
    assert!(unexplained.is_empty(), "{}", unexplained.join("\n"));
    assert!(
        report.unused.is_empty(),
        "rows that explain nothing: {:?}",
        report.unused
    );
    assert!(compared >= 15, "compared only {compared} submissions");
    assert!(
        decisions >= 4 && reasons.len() == 2,
        "only {decisions} decisions, {reasons:?}"
    );
}

/// A test database to record the runs in, as `ace hunter` does.
struct Recorder {
    _db: ace_core::testing::TestDb,
    _cache: tempfile::TempDir,
    service: ace_service::Service,
    bucket: ace_core::bucket::Bucket,
    actor: ace_service::Actor,
}

impl Recorder {
    async fn new() -> Recorder {
        use ace_core::bucket::{Bucket, BucketSettings};
        use ace_store::{BucketConfig, NodeCache, Store};

        let db = ace_core::testing::TestDb::new().await;
        let cache = tempfile::tempdir().expect("a cache directory");
        let store = Store::new(
            &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
            NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
        )
        .await;
        let orchestrator = ace_core::orchestrator::Orchestrator::new(
            ace_core::eligibility::Catalog::new(vec![]),
            ace_core::modes::Modes::ace3(),
        );
        Recorder {
            service: ace_service::Service::new(db.db().clone(), orchestrator),
            bucket: Bucket::new(db.db().clone(), store, BucketSettings::default()),
            actor: ace_service::Actor::Internal {
                id: ace_service::Component::new("hunter").expect("valid"),
            },
            _db: db,
            _cache: cache,
        }
    }

    /// Records a hunt as loaded, so its suppressions can be listed by its uuid.
    async fn loaded(&self, hunt: &Hunt, path: &str) {
        let row = ace_service::LoadedHuntRow {
            kind: "splunk".to_owned(),
            path: path.to_owned(),
            name: Some(hunt.config.name.clone()),
            uuid: Some(hunt.config.uuid.clone()),
            enabled: Some(hunt.config.enabled),
            frequency: Some(hunt.config.frequency.clone()),
            error: None,
            svs: None,
        };
        let mut rows: Vec<ace_service::LoadedHuntRow> = self
            .service
            .hunts(&self.actor)
            .await
            .expect("lists")
            .into_iter()
            .map(|h| h.hunt)
            .collect();
        rows.push(row);
        self.service
            .sync_hunts(&self.actor, "splunk", &rows)
            .await
            .expect("records");
    }

    /// The rows a run wrote, as listed through the `hunt` router's service function, oldest first.
    async fn rows(&self, hunt: &Hunt, ids: &[i64]) -> Vec<Json> {
        let page = self
            .service
            .hunt_suppressions(&self.actor, &hunt.config.uuid, Some(500), None)
            .await
            .expect("lists");
        let mut rows: Vec<&ace_service::Suppression> = page
            .suppressions
            .iter()
            .filter(|s| ids.contains(&s.id))
            .collect();
        rows.sort_by_key(|s| s.id);
        rows.into_iter()
            .map(|s| {
                json!({
                    "reason": s.reason,
                    "key": s.key,
                    "group_value": s.group_value,
                    "description": s.description,
                    "event_time": isoformat(&s.event_time),
                    "window_start": isoformat(&s.window_start),
                    "window_end": isoformat(&s.window_end),
                    "cause_root": s.cause_root.map(|r| r.to_string()),
                })
            })
            .collect()
    }
}

/// A submission reaches the core with its detection on its signature_id observable, its event time's
/// source, and the rest of what ace3 records as its origin.
#[test]
fn a_hunt_submission_becomes_the_core_s() {
    let submission: ace_hunt::query::Submission = {
        let reference: Json = serde_json::from_str(
            &std::fs::read_to_string(tools().join("reference/query.json")).expect("the reference"),
        )
        .expect("JSON");
        let _ = reference;
        ace_hunt::query::Submission {
            key: None,
            group_value: None,
            suppression_key: None,
            description: "d".to_owned(),
            instructions: "i".to_owned(),
            analysis_mode: "correlation".to_owned(),
            alert_type: "a".to_owned(),
            queue: "default".to_owned(),
            tool: "hunter-splunk".to_owned(),
            tool_instance: "h".to_owned(),
            event_time: Utc::now(),
            event_time_source: EventTimeSource::QueryTime,
            details: serde_json::Map::new(),
            extensions: serde_json::Map::new(),
            tags: vec!["vpn".to_owned(), "correlated".to_owned()],
            pivot_links: vec![
                ace_hunt::query::PivotLink {
                    url: "https://splunk.example.com/search?q=x".to_owned(),
                    icon: Some("splunk".to_owned()),
                    text: "Search".to_owned(),
                },
                // ace3 would draw these; ace-rs shows only https:// with a named icon
                ace_hunt::query::PivotLink {
                    url: "http://splunk.example.com/".to_owned(),
                    icon: None,
                    text: "Plain".to_owned(),
                },
                ace_hunt::query::PivotLink {
                    url: "https://splunk.example.com/".to_owned(),
                    icon: Some("images/vt.png".to_owned()),
                    text: "A static file".to_owned(),
                },
            ],
            summary_details: vec![],
            detections: vec![ace_hunt::query::Detection {
                description: "hunt x (splunk) matched".to_owned(),
                signature_uuid: "u".to_owned(),
                signature_version: "unknown".to_owned(),
                signature_family: "hunt".to_owned(),
            }],
            observables: vec![
                ace_hunt::query::observable::Observable::create("signature_id", "u", false)
                    .expect("made"),
                ace_hunt::query::observable::Observable::create("no_such_type", "x", false)
                    .expect("made"),
            ],
            files: vec![],
            rows: vec![],
        }
    };
    let (core, origin) = to_core(&submission);
    assert_eq!(core.analysis_mode.as_deref(), Some("correlation"));
    assert!(origin.event_time_from_query);
    assert_eq!(
        origin.observables.len(),
        1,
        "the unknown type is in the origin only"
    );
    assert_eq!(origin.observables[0].detections.len(), 1);
    assert_eq!(
        origin.details.as_ref().expect("details")["alert_type"],
        json!("a")
    );
    // the hunt's tags are the root's (decision 54), and stay in its details
    assert_eq!(origin.tags, ["vpn", "correlated"]);
    assert_eq!(
        origin.details.as_ref().expect("details")["tags"],
        json!(["vpn", "correlated"])
    );
    // the hunt's links are the root's, less those ace-rs can't show (decision 32 part (b))
    assert_eq!(
        origin.pivot_links,
        [
            ace_results::PivotLink::new("https://splunk.example.com/search?q=x", "Search")
                .with_icon("splunk")
        ]
    );
}

/// A hunter whose overlay's `query_sources:` is `query_sources`, each an entry of ace3's form
/// (`type` and its `kwargs`, here `instance`) made the overlay's (`type`, and its instance bound to
/// its slot `splunk`).
fn sources_hunter(query_sources: Json) -> Hunter {
    let config = config(Path::new("/nowhere"), "dev");
    let entries: BTreeMap<String, ace_sdk::overlay::QuerySourceSection> = query_sources
        .as_object()
        .expect("an object")
        .iter()
        .map(|(name, entry)| {
            let mut settings = entry.as_object().expect("an entry").clone();
            let kind = settings.remove("type").expect("a type");
            let instance = settings.remove("instance").expect("an instance");
            assert!(settings.is_empty(), "{settings:?}");
            (
                name.clone(),
                ace_sdk::overlay::QuerySourceSection {
                    kind: kind.as_str().expect("a type").to_owned(),
                    settings: None,
                    connections: BTreeMap::from([(
                        "splunk".to_owned(),
                        instance.as_str().expect("a name").to_owned(),
                    )]),
                },
            )
        })
        .collect();
    let overlay = ace_sdk::Overlay {
        query_sources: Some(entries),
        ..splunk_overlay("https://127.0.0.1:1")
    };
    Hunter::for_app(config, &secrets(), &App::new(), &overlay).expect("a hunter")
}

/// The hunter records what SVS reads of each hunt file it loads, whether or not the file loaded as a hunt
/// (PLAN.md 7.10 batch 5): a run's windows are computed by `ace serve`, which has no hunt files, from
/// these rows.
#[tokio::test]
async fn a_reload_records_what_svs_reads_of_each_hunt() {
    let work = tempfile::tempdir().expect("a directory");
    let hunts = copy_hunts(work.path());
    // a file that names a hunt and doesn't load as one still has its timing
    let broken = "11111111-aaaa-4aaa-8aaa-111111111111";
    std::fs::write(
        hunts.join("broken.yaml"),
        format!(
            "rule:\n  uuid: {broken}\n  name: broken\n  enabled: true\n  type: splunk\n  \
             frequency: '00:10:00'\n  time_range: '01:00:00'\n  suppression: '02:00:00'\n  \
             tags: [b, a, b]\n"
        ),
    )
    .expect("writes a hunt");
    let config = config(&hunts, "PRODUCTION");
    let hunter = Hunter::new(
        config.clone(),
        &secrets(),
        &splunk_overlay("https://127.0.0.1:8089"),
    )
    .expect("a hunter")
    .with_home(work.path().to_owned());
    let app = App::new().hunt_type(ace_hunt::types::Splunk::default());
    let recorder = Recorder::new().await;

    let loaded = super::reload(&app, &hunter, &recorder.service, &recorder.actor, &config).await;

    let rows = recorder
        .service
        .hunts(&recorder.actor)
        .await
        .expect("the hunts");
    assert!(!loaded.is_empty() && rows.len() > loaded.len(), "{rows:?}");
    for row in &rows {
        let svs = row.hunt.svs.as_ref().unwrap_or_else(|| panic!("{row:?}"));
        match &row.hunt.error {
            // a hunt that loaded: SVS reads the same uuid and switch the hunter runs it by
            None => assert_eq!(
                (Some(&svs.uuid), Some(svs.enabled)),
                (row.hunt.uuid.as_ref(), row.hunt.enabled),
                "{row:?}"
            ),
            Some(_) => assert_eq!(row.hunt.path, "broken.yaml", "{row:?}"),
        }
        assert_eq!(svs.content_hash.len(), 64);
    }
    let failed = rows
        .iter()
        .find(|row| row.hunt.path == "broken.yaml")
        .expect("the file that didn't load");
    assert!(failed.hunt.error.is_some() && failed.hunt.name.is_none());
    let svs = failed.hunt.svs.as_ref().expect("its svs info");
    assert_eq!(
        serde_json::to_value(svs).expect("JSON"),
        json!({
            "uuid": broken, "name": "broken", "enabled": true, "latency_seconds": 4200,
            "suppression_seconds": 7200, "per_group": false, "content_hash": svs.content_hash,
            "tags": ["a", "b"],
        })
    );
    // and that is what a registration's windows read
    let pool = recorder._db.db().pool();
    let mut conn = pool.acquire().await.expect("a connection");
    let recorded = ace_core::svs::windows::recorded_hunts(&mut conn)
        .await
        .expect("reads the recorded hunts");
    assert_eq!(recorded.len(), rows.len());
    assert_eq!(
        ace_core::svs::windows::hunt_latencies(&recorded)[broken],
        chrono::TimeDelta::minutes(70)
    );
    // loading the same files again records nothing new
    let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(pool)
        .await
        .expect("counts");
    super::reload(&app, &hunter, &recorder.service, &recorder.actor, &config).await;
    let again: i64 = sqlx::query_scalar("SELECT count(*) FROM service.audit")
        .fetch_one(pool)
        .await
        .expect("counts");
    assert_eq!(again, audited);
}

/// test_sources_loader.py test_registers_configured_source: a source as configured, on the
/// instance it names (ace3's `kwargs`).
#[tokio::test(flavor = "multi_thread")]
async fn test_registers_configured_source() {
    let hunter = sources_hunter(json!({"rec": {"type": "splunk", "instance": "eastern"}}));
    let sources = hunter.query_sources(&CancellationToken::new());
    assert_eq!(sources.names(), ["rec"]);
    // eastern's timezone is the one its display uses
    let spec = sources
        .get("rec")
        .expect("registered")
        .format_timespec_for_display(
            Time::from(
                DateTime::parse_from_rfc3339("2026-05-18T12:26:32Z")
                    .expect("a time")
                    .with_timezone(&Utc),
            ),
            Time::from(
                DateTime::parse_from_rfc3339("2026-05-18T12:31:32Z")
                    .expect("a time")
                    .with_timezone(&Utc),
            ),
        )
        .expect("formats");
    // test_splunk_source.py test_format_timespec_uses_configured_timezone: UTC 12:26-12:31 is
    // EDT 08:26-08:31 on 2026-05-18
    assert_eq!(
        spec.as_deref(),
        Some("earliest=05/18/2026:08:26:32 latest=05/18/2026:08:31:32")
    );
}

/// test_loaded_flag_prevents_double_registration and test_force_reloads: ace3 keeps its sources in
/// a module global loaded once; ace-rs builds them for each correlation from the configuration, so a
/// run's sources are always the configuration's, and a stop ends only that run's.
#[tokio::test(flavor = "multi_thread")]
async fn test_loaded_flag_prevents_double_registration() {
    let hunter = sources_hunter(json!({"rec": {"type": "splunk", "instance": "default"}}));
    let first = hunter.query_sources(&CancellationToken::new());
    let second = hunter.query_sources(&CancellationToken::new());
    assert_eq!(first.names(), second.names());
}

/// test_failing_source_does_not_abort_others: a source on an instance the overlay hasn't fails to
/// load, as ace3's source whose class raises, and the others load.
#[tokio::test(flavor = "multi_thread")]
async fn test_failing_source_does_not_abort_others() {
    let hunter = sources_hunter(json!({
        "boom": {"type": "splunk", "instance": "no_such_splunk"},
        "rec": {"type": "splunk", "instance": "default"},
    }));
    let sources = hunter.query_sources(&CancellationToken::new());
    assert!(sources.get("rec").is_ok());
    assert!(matches!(sources.get("boom"), Err(e) if e.contains("not registered")));
}

/// test_no_op_when_hunter_config_absent.
#[tokio::test(flavor = "multi_thread")]
async fn test_no_op_when_hunter_config_absent() {
    let hunter = sources_hunter(json!({}));
    assert!(hunter.query_sources(&CancellationToken::new()).is_empty());
}

/// test_splunk_source.py test_default_config_name: with no `query_sources`, `splunk` is the
/// `default` instance, as ace3's default configuration registers it.
#[tokio::test(flavor = "multi_thread")]
async fn test_default_config_name() {
    let overlay = splunk_overlay("https://127.0.0.1:1");
    assert_eq!(overlay.query_sources, None);
    let hunter = Hunter::for_app(
        config(Path::new("/nowhere"), "dev"),
        &secrets(),
        &App::new(),
        &overlay,
    )
    .expect("a hunter");
    assert_eq!(
        hunter.query_sources(&CancellationToken::new()).names(),
        ["splunk"]
    );
    assert_eq!(
        default_query_sources()["splunk"].connections,
        BTreeMap::from([("splunk".to_owned(), "default".to_owned())])
    );
    // without an instance named default, ace3's default source doesn't build, and the hunter
    // still starts
    let hunter = Hunter::for_app(
        config(Path::new("/nowhere"), "dev"),
        &Secrets::new(),
        &App::new(),
        &ace_sdk::Overlay::default(),
    )
    .expect("a hunter");
    assert!(hunter.query_sources(&CancellationToken::new()).is_empty());
}

/// test_default_time_field_and_format.
#[tokio::test(flavor = "multi_thread")]
async fn test_default_time_field_and_format() {
    let hunter = sources_hunter(json!({"splunk": {"type": "splunk", "instance": "default"}}));
    let sources = hunter.query_sources(&CancellationToken::new());
    let splunk = sources.get("splunk").expect("registered");
    assert_eq!(splunk.default_time_field(), Some("_time"));
    assert_eq!(splunk.default_time_format(), Some("iso8601"));
}

/// test_execute_query_passes_correct_params: the job has the query and its window, as ace3's
/// SplunkClient.query makes it; test_execute_query_returns_results and
/// test_execute_query_accepts_and_ignores_source_options are the correlated cases above, whose
/// queries' rows are ace3's and whose forms match ace3's.
#[test]
fn test_execute_query_passes_correct_params() {
    let start = Time::from(
        DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z")
            .expect("a time")
            .with_timezone(&Utc),
    );
    let end = Time::from(
        DateTime::parse_from_rfc3339("2024-01-02T00:00:00Z")
            .expect("a time")
            .with_timezone(&Utc),
    );
    assert_eq!(
        ace_hunt::splunk::correlation_form("search index=main", start, end),
        [
            (
                "search",
                "search earliest=01/01/2024:00:00:00 latest=01/02/2024:00:00:00  index=main"
            ),
            ("max_count", "1000"),
            ("exec_mode", "normal"),
            ("earliest_time", "2024-01-01T00:00:00+00:00"),
            ("latest_time", "2024-01-02T00:00:00+00:00"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
    // a generating command is sent as it is
    assert_eq!(
        ace_hunt::splunk::correlation_form("| inputlookup x", start, end)[0].1,
        "| inputlookup x"
    );
}

/// test_format_timespec_unknown_config_raises: ace3 raises when it formats for an instance it
/// hasn't; ace-rs never builds a source for one (test_failing_source_does_not_abort_others).
#[tokio::test(flavor = "multi_thread")]
async fn test_format_timespec_unknown_config_raises() {
    let hunter =
        sources_hunter(json!({"splunk": {"type": "splunk", "instance": "no_such_splunk"}}));
    assert!(
        hunter
            .query_sources(&CancellationToken::new())
            .get("splunk")
            .is_err()
    );
}

struct Echo(String);

impl ace_hunt::correlate::command::CommandType for Echo {
    fn execute(
        &self,
        _: &ace_hunt::correlate::command::CommandContext<'_>,
        _: &Json,
    ) -> Result<String, String> {
        Ok(self.0.clone())
    }
}

/// test_command_types.py TestLoadCommandTypesFromConfig: ace3 imports each configured class with
/// its `kwargs`; ace-rs's binary adds each with `App::command_type`, the integration's own settings in
/// what it builds.
#[test]
fn test_registers_configured_type_with_kwargs() {
    let app = App::new().command_type("echo", || Ok(Arc::new(Echo(">> ".to_owned()))));
    let types = app.command_types();
    assert_eq!(types.names(), ["echo"]);
}

/// test_loaded_flag_prevents_reload: the registry is built once a process, each call a fresh one.
#[test]
fn test_loaded_flag_prevents_reload() {
    let app = App::new().command_type("echo", || Ok(Arc::new(Echo(String::new()))));
    let (first, second) = (app.command_types(), app.command_types());
    assert!(!Arc::ptr_eq(
        first.get("echo").expect("registered"),
        second.get("echo").expect("registered")
    ));
}

#[test]
fn test_failing_type_does_not_abort_others() {
    let app = App::new()
        .command_type("boom", || Err("RuntimeError: constructor boom".to_owned()))
        .command_type("echo", || Ok(Arc::new(Echo(String::new()))));
    let types = app.command_types();
    assert!(types.get("echo").is_ok());
    assert!(types.load_errors()["boom"].contains("constructor boom"));
    // the failure, not a bare unknown type, is what a hunt using it is told
    assert!(
        matches!(types.get("boom"), Err(e) if e.contains("failed to load: RuntimeError: constructor boom"))
    );
}

#[test]
fn test_no_op_when_hunter_config_absent_for_types() {
    assert!(App::new().command_types().names().is_empty());
}

/// test_config_entry_rejects_unknown_keys: ace3's configuration entry is a model; ace-rs's is a call,
/// whose name is checked as ace3 checks a registered one.
#[test]
fn test_config_entry_rejects_unknown_keys() {
    let app = App::new().command_type("Echo", || Ok(Arc::new(Echo(String::new()))));
    let types = app.command_types();
    assert!(types.names().is_empty());
    assert!(types.load_errors()["Echo"].contains("invalid correlation command type name"));
}

/// test_default_config_declares_no_command_types: the open-source binary adds none.
#[test]
fn test_default_config_declares_no_command_types() {
    assert!(App::new().command_types().names().is_empty());
}

/// `rule_dirs` naming a hunt type the binary lacks is a warning when the hunter starts, so a type a
/// site's binary would add isn't silently never loaded.
#[test]
fn rule_dirs_naming_a_type_the_binary_lacks_is_found() {
    let mut config = config(Path::new("/signatures"), "DEV");
    let app = crate::App::new().hunt_type(ace_hunt::types::Splunk::default());
    assert!(unknown_types(&app, &config).is_empty());
    config
        .rule_dirs
        .insert("rapid7".to_owned(), vec![PathBuf::from("hunts/rapid7")]);
    config
        .rule_dirs
        .insert("example".to_owned(), vec![PathBuf::from("hunts/example")]);
    assert_eq!(unknown_types(&app, &config), ["example", "rapid7"]);
}

/// PLAN.md decision 42, ace3's `schedulable`: a hunt type is schedulable unless the overlay's
/// `hunt_types.<type>.schedulable` says false. Then the hunter refuses to start when `rule_dirs`
/// names the type, in ace3's words; builds no search for it, so a hunt of the type is skipped
/// saying why; and resolves none of that search's secrets (here every Splunk instance's), keeping a
/// query source's.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_type_that_isn_t_schedulable_runs_no_hunts() {
    let app = App::new();
    let schedulable = splunk_overlay("https://127.0.0.1:1");
    assert!(schedulable.hunt_type_schedulable("splunk"));
    let mut text = splunk_connections("https://127.0.0.1:1");
    text["hunt_types"] = json!({"splunk": {"schedulable": false}});
    let overlay = ace_sdk::Overlay::from_yaml(&text.to_string()).expect("an overlay");
    assert!(!overlay.hunt_type_schedulable("splunk"));
    app.check_overlay(&overlay).expect("the overlay checks");

    let refused = Hunter::for_app(
        config(Path::new("/nowhere"), "dev"),
        &secrets(),
        &app,
        &overlay,
    )
    .err()
    .expect("rule_dirs names the type");
    assert_eq!(
        refused.to_string(),
        "hunt type splunk defines rule_dirs but is not schedulable; those hunts would never load, \
         so remove rule_dirs or set schedulable to true"
    );

    // the search's every instance is gone from the hunter's secrets; ace3's default query source,
    // splunk on default, keeps its own
    assert_eq!(
        app.hunter_secret_names(&schedulable),
        ["splunk_default_password", "splunk_eastern_password"]
    );
    assert_eq!(
        app.hunter_secret_names(&overlay),
        ["splunk_default_password"]
    );

    let mut without = config(Path::new("/nowhere"), "dev");
    without.rule_dirs.clear();
    let hunter = Hunter::for_app(without, &secrets(), &app, &overlay).expect("a hunter");
    let why = hunter.search_of("splunk").err().expect("no search");
    assert_eq!(
        why,
        "splunk hunts' search failed to load: the splunk hunt type isn't schedulable (the \
         overlay's hunt_types.splunk.schedulable)"
    );
    assert!(hunter.load(&ace_hunt::types::Splunk::default()).is_empty());
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("hunt.yaml");
    std::fs::write(
        &path,
        "rule:\n  uuid: 00000000-0000-0000-0000-00000000c002\n  name: n\n  type: splunk\n  \
         enabled: true\n  description: d\n  alert_type: a\n  frequency: '00:05:00'\n  \
         time_range: '00:05:00'\n  full_coverage: false\n  use_index_time: true\n  \
         instance_types: [dev]\n  query: index=main\n",
    )
    .expect("writes");
    let hunt = ace_hunt::load_hunt(
        &path,
        &ace_hunt::types::Splunk::default(),
        &LoadOptions::default(),
    )
    .expect("loads");
    let tick = hunter
        .tick(
            &hunt,
            &State::default(),
            "unknown",
            Utc::now(),
            &CancellationToken::new(),
        )
        .await;
    assert_eq!(tick.skipped.as_deref(), Some(why.as_str()));
    assert!(tick.search.is_none());
}

/// PLAN.md decision 41: Splunk's instances are the overlay's connections of type `splunk`. The
/// hunt search takes every one by its name, so `ace hunter` resolves each instance's secret under
/// ace3's name and nothing else; a query source binds one; an entry can't bind the search's slot by
/// name, and a hunt naming an instance the overlay hasn't fails to load.
#[tokio::test(flavor = "multi_thread")]
async fn splunk_instances_are_connections_taken_by_name() {
    let overlay = splunk_overlay("https://127.0.0.1:1");
    let app = App::new();
    app.check_overlay(&overlay).expect("the overlay checks");
    assert_eq!(
        app.hunter_secret_names(&overlay),
        ["splunk_default_password", "splunk_eastern_password"]
    );
    // the instances' passwords are what a correlation's output is scrubbed of
    let hunter = Hunter::for_app(
        config(Path::new("/nowhere"), "dev"),
        &secrets(),
        &app,
        &overlay,
    )
    .expect("a hunter");
    assert!(hunter.secrets.iter().any(|s| s == "ace-rs-fake-password"));
    let search = hunter.search_of("splunk").expect("the splunk search");
    let loaded = |instance: &str| {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("hunt.yaml");
        std::fs::write(
            &path,
            format!(
                "rule:\n  uuid: 00000000-0000-0000-0000-00000000c001\n  name: n\n  type: splunk\n  \
                 enabled: true\n  description: d\n  alert_type: a\n  frequency: '00:05:00'\n  \
                 time_range: '00:05:00'\n  full_coverage: false\n  use_index_time: true\n  \
                 splunk_config: {instance}\n  query: index=main\n"
            ),
        )
        .expect("writes");
        let checked = ace_hunt::search::Checked {
            kind: &ace_hunt::types::Splunk::default(),
            search: search.as_ref(),
        };
        ace_hunt::load_hunt(&path, &checked, &LoadOptions::default()).map(drop)
    };
    assert!(loaded("eastern").is_ok());
    let missing = loaded("ops").expect_err("an instance the overlay hasn't");
    assert!(
        missing
            .to_string()
            .contains("splunk config for ops not found"),
        "{missing}"
    );

    // the search's slot takes instances by name; an entry binding it is refused
    let mut bound = splunk_connections("https://127.0.0.1:1");
    bound["hunt_types"] = json!({"splunk": {"connections": {"splunk": "default"}}});
    let bound = ace_sdk::Overlay::from_yaml(&bound.to_string()).expect("an overlay");
    let refused = app.check_overlay(&bound).expect_err("refused");
    assert!(
        refused.contains("hunt_types.splunk.connections.splunk")
            && refused.contains("by its own name"),
        "{refused}"
    );
}

/// `ace serve` builds a Splunk query source with its instance's settings and none of its secrets
/// (PLAN.md decision 41), so a hunt's validation has the instance's time field and its window in
/// the instance's timezone, and no query runs.
#[tokio::test(flavor = "multi_thread")]
async fn ace_serve_validates_with_splunk_sources_and_no_secrets() {
    let mut overlay = splunk_connections("https://127.0.0.1:1");
    overlay["query_sources"] =
        json!({"eastern": {"type": "splunk", "connections": {"splunk": "eastern"}}});
    let overlay = ace_sdk::Overlay::from_yaml(&overlay.to_string()).expect("an overlay");
    let sources = validation_sources(&App::new(), &overlay);
    assert_eq!(sources.names(), ["eastern"]);
    let eastern = sources.get("eastern").expect("built");
    assert_eq!(eastern.default_time_field(), Some("_time"));
    let at = |t: &str| {
        Time::from(
            DateTime::parse_from_rfc3339(t)
                .expect("a time")
                .with_timezone(&Utc),
        )
    };
    let (start, end) = (at("2026-05-18T12:26:32Z"), at("2026-05-18T12:31:32Z"));
    assert_eq!(
        eastern
            .format_timespec_for_display(start, end)
            .expect("formats")
            .as_deref(),
        Some("earliest=05/18/2026:08:26:32 latest=05/18/2026:08:31:32")
    );
    let refused = eastern
        .execute_query(
            "search index=main",
            start,
            end,
            chrono::TimeDelta::seconds(5),
            &JsonMap::new(),
        )
        .expect_err("no query runs");
    assert!(refused.contains("only in ace hunter"), "{refused}");
    // ace3's default source, splunk on default, without query_sources:
    let defaults = validation_sources(&App::new(), &splunk_overlay("https://127.0.0.1:1"));
    assert_eq!(defaults.names(), ["splunk"]);
}

/// The job forms a replay was sent, which hold the search and its window.
fn job_forms(replay: &HttpReplay) -> Vec<String> {
    replay
        .requests()
        .into_iter()
        .filter(|r| r.method == "POST" && r.url.ends_with("/jobs/"))
        .map(|r| String::from_utf8_lossy(&r.body).into_owned())
        .collect()
}

/// `ace hunt execute` (ace3's, `manual_hunt`): a hand run runs a hunt its schedule wouldn't, a
/// disabled one on a hunter of another instance type, through the same search: without times it
/// searches what a first scheduled run searches, with the same job form, and makes the same
/// submissions; with times it searches them. The run starts from no state and its state is the
/// caller's to drop.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_run_by_hand_runs_whatever_its_schedule_says() {
    let reference: Json = serde_json::from_str(
        &std::fs::read_to_string(tools().join("reference/query.json"))
            .expect("make-query-hunts' output"),
    )
    .expect("JSON");
    let instance_type = reference["instance_type"]
        .as_str()
        .expect("an instance type");
    let recorded = &reference["cases"]["plain.yaml"][0];
    let now = DateTime::parse_from_rfc3339(recorded["now"].as_str().expect("a time"))
        .expect("a time")
        .with_timezone(&Utc);
    let work = tempfile::tempdir().expect("a directory");
    let hunts = copy_hunts(work.path());
    let dir = work.path().join("http/plain");
    recording(
        &dir,
        recorded["exchanges"].as_array().expect("its exchanges"),
    );
    let mut hunt = ace_hunt::load_hunt(
        &hunts.join("plain.yaml"),
        &ace_hunt::types::Splunk::default(),
        &LoadOptions::default(),
    )
    .expect("loads");
    let stop = CancellationToken::new();
    let hunter_at = |replay: &HttpReplay, instance_type: &str| {
        Hunter::new(
            config(&hunts, instance_type),
            &secrets(),
            &splunk_overlay(&replay.local_url("https://127.0.0.1:8089")),
        )
        .expect("a hunter")
        .with_home(work.path().to_owned())
    };

    let replay = HttpReplay::start(&dir, &[]).await.expect("the replay");
    let scheduled = hunter_at(&replay, instance_type)
        .tick(&hunt, &State::default(), "unknown", now, &stop)
        .await;
    assert_eq!(
        (scheduled.skipped.as_deref(), scheduled.error.as_deref()),
        (None, None)
    );
    let scheduled_forms = job_forms(&replay);
    assert_eq!(scheduled_forms.len(), 1);

    hunt.config.enabled = false;
    let replay = HttpReplay::start(&dir, &[]).await.expect("the replay");
    let hunter = hunter_at(&replay, "production");
    let skipped = hunter
        .tick(&hunt, &State::default(), "unknown", now, &stop)
        .await;
    assert_eq!(skipped.skipped.as_deref(), Some("disabled"));
    let by_hand = hunter
        .execute(&hunt, None, None, "unknown", now, &stop)
        .await;
    assert_eq!(
        (by_hand.skipped.as_deref(), by_hand.error.as_deref()),
        (None, None)
    );
    assert_eq!(by_hand.window, scheduled.window);
    assert_eq!(job_forms(&replay), scheduled_forms);
    assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    let submissions = |tick: &Tick| -> Vec<Json> {
        tick.processed
            .submissions
            .iter()
            .map(ace_rs_submission)
            .collect()
    };
    assert_eq!(by_hand.processed.submissions.len(), 2);
    assert_eq!(submissions(&by_hand), submissions(&scheduled));

    // given times, it searches them
    let (start, end) = (
        now - chrono::TimeDelta::hours(3),
        now - chrono::TimeDelta::hours(2),
    );
    let replay = HttpReplay::start(&dir, &[]).await.expect("the replay");
    let given = hunter_at(&replay, "production")
        .execute(&hunt, Some(start), Some(end), "unknown", now, &stop)
        .await;
    assert_eq!(given.error, None);
    assert_eq!(
        given.window,
        Some(Window {
            target_start: start,
            target_end: end,
            start,
            end,
        })
    );
    let forms = job_forms(&replay);
    assert_eq!(forms.len(), 1);
    assert_ne!(forms, scheduled_forms, "the window is in the job's form");

    // ace3's output of the first, with its details and events
    let mut out = String::new();
    crate::hunt::describe(&mut out, &by_hand.processed.submissions[0], true, true);
    let first = out.lines().next().expect("a line");
    assert_eq!(first, "CORP\\alice signed in from  10.1.2.3 : vpn");
    assert!(
        out.contains(
            "\n\t(*) Source IP (ip) - 10.1.2.3 - 2026-11-01 11:55:01+00:00 tags [seen:vpn] direc [crawl]\n"
        ),
        "{out}"
    );
    assert!(out.contains("\n\t(+) app:vpn\n"), "{out}");
    assert!(
        out.contains(
            "\n\t🔗 pivot (https://splunk.example.com/search?q=CORP\\alice)[CORP\\alice in splunk]\n"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "BEGIN EVENTS\n{\n \"_time\": \"2026-11-01T11:55:01.000+00:00\",\n \"app\": \"vpn\",\n"
        ),
        "{out}"
    );
    assert!(out.ends_with("}\nEND EVENTS\n"), "{out}");

    // a file a mapping made prints where ace3's root has it: after the observables before it
    let mut with_file = by_hand.processed.submissions[0].clone();
    let after = with_file.observables.len();
    with_file.files.push(ace_hunt::query::extract::FileContent {
        file_name: "task.xml".to_owned(),
        content: b"<Task/>".to_vec(),
        directives: vec!["extract_iocs".to_owned()],
        tags: Vec::new(),
        volatile: false,
        display_type: None,
        position: after,
    });
    let mut out = String::new();
    crate::hunt::describe(&mut out, &with_file, true, false);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[after + 1],
        "\t(*) file - task.xml direc [extract_iocs]",
        "{out}"
    );
    assert!(lines[after].starts_with("\t(*) signature_id - "), "{out}");
    assert_eq!(files_of(&with_file)[0].name, "task.xml");
}

/// A hand run's window: its time range up to now, or the times given, each defaulting to the hunt's
/// own, and never moved by its `offset`, which moves a scheduled run's. A window that ends before it
/// starts fails the run.
#[test]
fn a_hand_run_s_window_isn_t_offset() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("hunt.yaml");
    std::fs::write(
        &path,
        "rule:\n  uuid: 00000000-0000-0000-0000-00000000c003\n  name: n\n  type: splunk\n  \
         enabled: true\n  description: d\n  alert_type: a\n  frequency: '00:05:00'\n  \
         time_range: '00:10:00'\n  offset: '00:05:00'\n  full_coverage: false\n  \
         use_index_time: true\n  query: index=main\n",
    )
    .expect("writes");
    let hunt = ace_hunt::load_hunt(
        &path,
        &ace_hunt::types::Splunk::default(),
        &LoadOptions::default(),
    )
    .expect("loads");
    let config = &hunt.config;
    let now = DateTime::parse_from_rfc3339("2026-11-01T12:00:00Z")
        .expect("a time")
        .with_timezone(&Utc);
    let minutes = chrono::TimeDelta::minutes;
    let scheduled = schedule::window(config, &State::default(), now).expect("a window");
    assert_eq!(
        (scheduled.start, scheduled.end),
        (now - minutes(15), now - minutes(5))
    );
    let by_hand = manual_window(config, None, None, now).expect("a window");
    assert_eq!(
        by_hand,
        Window {
            target_start: now - minutes(10),
            target_end: now,
            start: now - minutes(10),
            end: now,
        }
    );
    let from = manual_window(config, Some(now - minutes(60)), None, now).expect("a window");
    assert_eq!((from.start, from.end), (now - minutes(60), now));
    let to = manual_window(config, None, Some(now - minutes(2)), now).expect("a window");
    assert_eq!((to.start, to.end), (now - minutes(10), now - minutes(2)));
    let backwards = manual_window(config, None, Some(now - minutes(30)), now)
        .expect_err("it ends before it starts");
    assert!(backwards.contains("isn't before its end"), "{backwards}");
}
