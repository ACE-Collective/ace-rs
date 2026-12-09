//! PLAN.md 7.4: the newly registered domains module against ace3's reference dumps. ace3 read the
//! SQLite list its own refresh built from tools/ace3/dumps/fixtures/nrd/lists; here the module's
//! `newly-registered` read is answered with what the core answers from the same domains (the core's
//! read is tested against the same list through the lease API in ace-pool's lease_api test). RDAP is
//! the recorded bootstrap and example.com of the RDAP module's dump with fixtures/nrd/rdap's
//! hand-written registrations, replayed on 127.0.0.1, so an error naming a URL names the replay's,
//! which the test writes back as the recorded one. Every difference is listed in
//! differences.md, next to this file.

use std::collections::HashMap;
use std::sync::Arc;

use ace_mod_nrd::{MANIFEST, NrdAnalyzer, TAG};
use ace_results::ObservableKind;
use ace_sdk::{ModuleError, Outcome, Sandbox};
use ace_testkit::reads::FakeReads;
use ace_testkit::reference::{Dump, ListedDifferences, diff, dumps_dir, normal_form};
use ace_testkit::replay::{HttpReplay, Recording};
use ace_testkit::{Harness, HarnessError};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// The domains ace3's first refresh left in the list the dumps read.
fn listed_domains() -> Vec<String> {
    let reference: Value = serde_json::from_str(
        &std::fs::read_to_string(dumps_dir().join("nrd/reference.json")).expect("reads"),
    )
    .expect("JSON");
    reference["refresh"][0]["database"]["domains"]
        .as_array()
        .expect("domains")
        .iter()
        .map(|d| d.as_str().expect("a domain").to_owned())
        .collect()
}

/// What the core's `newly-registered` read answers for `value` over `domains`.
fn core_answer(value: &str, domains: &[String]) -> bool {
    let normalized = ace_sdk::nrd::normalize_lookup(value);
    !normalized.is_empty()
        && ace_sdk::nrd::candidates(&normalized)
            .iter()
            .any(|c| domains.contains(c))
}

async fn rdap_replay() -> HttpReplay {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("binds");
    let fixtures = ace_testkit::manifest_dir().join("../../tools/ace3/dumps/fixtures/nrd/rdap");
    let recorded = dumps_dir().join("rdap_analyzer/fqdn_example.com.http");
    let fixtures = Recording::load(&fixtures).expect("the fixtures load");
    let recorded = Recording::load(&recorded)
        .expect("the recording loads")
        .rewriting(&["https://data.iana.org/"]);
    HttpReplay::serve_on(listener, vec![fixtures, recorded], None)
        .await
        .expect("serves")
}

#[tokio::test]
async fn matches_the_reference_dumps_or_lists_each_difference() {
    let listed = ListedDifferences::load(&ace_testkit::manifest_dir().join("tests/differences.md"))
        .expect("differences.md reads");
    let domains = listed_domains();
    let mut compared = Vec::new();
    let dumps = Dump::all("nrd_analyzer").expect("the dumps read");
    assert_eq!(dumps.len(), 10);
    for dump in dumps {
        let input = &dump.value["input"]["observable"];
        let kind: ObservableKind = input["type"]
            .as_str()
            .expect("a type")
            .parse()
            .expect("a kind");
        let value = input["value"].as_str().expect("a value");
        let label = dump.value["input"]["label"].as_str().expect("a label");
        let max_age: i64 = label
            .rsplit(' ')
            .next()
            .and_then(|n| n.parse().ok())
            .expect("the label names the age");
        // the lookup runs when ace3's did, so the ages agree
        let now: DateTime<Utc> = dump
            .analysis("NRDAnalysis")
            .and_then(|a| a["details"]["matched_at"].as_str())
            .map(|t| t.parse().expect("ace3's time parses"))
            .unwrap_or_else(|| "2026-11-08T23:04:30Z".parse().expect("a time"));
        let replay = rdap_replay().await;
        let reads = Arc::new(FakeReads::new().answer(
            "newly-registered",
            json!({"listed": core_answer(value, &domains)}),
        ));
        let harness = Harness::<NrdAnalyzer>::with_settings(json!({
            "max_registration_age_days": max_age,
            "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
            "whois_fallback": false,
        }))
        .expect("harness")
        .reader(reads.clone())
        .at(now);
        let outcome = harness
            .run_lookup(harness.observable(kind, value))
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", dump.name));
        assert_eq!(
            reads.requests(),
            [("newly-registered", json!({"subject": null}))],
            "{}: only the task's own observable is asked about",
            dump.name
        );
        assert!(
            replay.unmatched().is_empty(),
            "{}: requests nothing was recorded for: {:?}",
            dump.name,
            replay.unmatched()
        );
        if dump.short_name() == "fqdn_ace4-fresh.com" {
            ace_testkit::check_view_fixture("nrd_fqdn_ace4_fresh_com", &outcome);
        }
        // an error names the URL asked, which here is the replay's
        let local = replay.local_url("https://");
        let ace_rs: Value = serde_json::from_str(
            &serde_json::to_string(&normal_form(&outcome))
                .expect("serializes")
                .replace(&local, "https://"),
        )
        .expect("JSON");
        compared.push((
            dump.short_name().to_owned(),
            diff(&dump.normal_form("NRDAnalysis"), &ace_rs),
        ));
    }
    if let Err(report) = listed.check(&compared, &[]) {
        panic!("{report}");
    }
}

/// A name the list doesn't have reads the list and asks RDAP nothing.
#[tokio::test]
async fn a_miss_asks_rdap_nothing() {
    let replay = rdap_replay().await;
    let harness = Harness::<NrdAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
    }))
    .expect("harness")
    .reader(Arc::new(
        FakeReads::new().answer("newly-registered", json!({"listed": false})),
    ));
    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.org"))
        .await
        .expect("runs");
    assert!(matches!(outcome, Outcome::Skipped(_)), "{outcome:?}");
    assert!(replay.requested().is_empty());
}

/// A core that can't answer fails the task as unavailable, so it runs again later; ace3's SQLite
/// read can't fail that way, and its failed query is a miss.
#[tokio::test]
async fn a_core_that_can_t_answer_fails_the_task_as_unavailable() {
    let harness = Harness::<NrdAnalyzer>::new()
        .expect("harness")
        .reader(Arc::new(FakeReads::new().unavailable("newly-registered")));
    let err = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "ace4-fresh.com"))
        .await
        .expect_err("unavailable");
    assert!(
        matches!(err, HarnessError::Module(ModuleError::Unavailable(_))),
        "{err}"
    );
}

/// The RDAP lookup's successes are remembered for the process, as ace3's memo does, so a second
/// hit on the same domain asks RDAP nothing more.
#[tokio::test]
async fn a_verified_domain_is_looked_up_once() {
    let replay = rdap_replay().await;
    let harness = Harness::<NrdAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
    }))
    .expect("harness")
    .reader(Arc::new(
        FakeReads::new().answer("newly-registered", json!({"listed": true})),
    ))
    .at("2026-11-08T00:00:00Z".parse().expect("a time"));
    for value in ["ace4-fresh.com", "login.ace4-fresh.com"] {
        let outcome = harness
            .run_lookup(harness.observable(ObservableKind::Fqdn, value))
            .await
            .expect("runs");
        assert!(matches!(outcome, Outcome::Done(_)), "{outcome:?}");
    }
    let asked: Vec<String> = replay
        .requested()
        .into_iter()
        .filter(|u| u.contains("/domain/"))
        .collect();
    assert_eq!(
        asked,
        ["https://rdap.verisign.com/com/v1/domain/ace4-fresh.com"]
    );
}

struct FakeWhois {
    addr: String,
    task: JoinHandle<()>,
}

impl FakeWhois {
    async fn start(responses: HashMap<String, String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr").to_string();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    continue;
                }
                let query = line.trim().to_ascii_lowercase();
                let reply = responses.get(&query).cloned().unwrap_or_default();
                let mut stream = reader.into_inner();
                drop(stream.write_all(reply.as_bytes()).await);
                drop(stream.shutdown().await);
            }
        });
        FakeWhois { addr, task }
    }
}

impl Drop for FakeWhois {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[test]
fn nrd_manifest_declares_whois_port_43() {
    let Sandbox::Network { tcp_ports } = MANIFEST.sandbox else {
        panic!("expected a network sandbox for nrd_analyzer");
    };
    assert!(
        tcp_ports.contains(&443) && tcp_ports.contains(&43),
        "expected ports 443 and 43 in nrd_analyzer manifest, got {tcp_ports:?}"
    );
}

#[tokio::test]
async fn nrd_verifies_edu_domains_via_whois_fallback() {
    let replay = rdap_replay().await;
    let educause = FakeWhois::start(HashMap::from([
        (
            "fresh-school.edu".to_owned(),
            "Domain Name: FRESH-SCHOOL.EDU\nDomain record activated: 01-Nov-2026\n".to_owned(),
        ),
        (
            "old-school.edu".to_owned(),
            "Domain Name: OLD-SCHOOL.EDU\nDomain record activated: 23-May-1985\n".to_owned(),
        ),
    ]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "edu".to_owned(),
        format!("refer: {}\n", educause.addr),
    )]))
    .await;

    let harness = Harness::<NrdAnalyzer>::with_settings(json!({
        "max_registration_age_days": 90,
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr,
    }))
    .expect("harness")
    .reader(Arc::new(
        FakeReads::new().answer("newly-registered", json!({"listed": true})),
    ))
    .at("2026-11-08T00:00:00Z".parse().expect("a time"));

    let Outcome::Done(fresh) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "portal.fresh-school.edu"))
        .await
        .expect("fresh .edu runs")
    else {
        panic!("expected Done for fresh .edu domain");
    };
    assert_eq!(fresh.error, None);
    assert_eq!(fresh.details.lookup_protocol.as_deref(), Some("whois"));
    assert_eq!(
        fresh.details.datetime_created.as_deref(),
        Some("2026-11-01 00:00:00")
    );
    assert_eq!(fresh.details.age_created_in_days.as_deref(), Some("7"));
    assert_eq!(fresh.analyzed.tags, [TAG]);

    let old = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "old-school.edu"))
        .await
        .expect("old .edu runs");
    assert!(
        matches!(old, Outcome::Skipped(_)),
        "expected old .edu domain to be suppressed, got {old:?}"
    );
}

#[tokio::test]
async fn nrd_verifies_via_whois_when_rdap_omits_registration_date_and_fails_open_when_both_fail() {
    let replay = rdap_replay().await;
    let registry = FakeWhois::start(HashMap::from([(
        "ace4-norecord.com".to_owned(),
        "Domain Name: ACE4-NORECORD.COM\nCreation Date: 2026-11-01T00:00:00Z\n".to_owned(),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([
        ("com".to_owned(), format!("refer: {}\n", registry.addr)),
        (
            "not-a-tld".to_owned(),
            "% This query returned 0 objects\n".to_owned(),
        ),
    ]))
    .await;

    let harness = Harness::<NrdAnalyzer>::with_settings(json!({
        "max_registration_age_days": 90,
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr,
    }))
    .expect("harness")
    .reader(Arc::new(
        FakeReads::new().answer("newly-registered", json!({"listed": true})),
    ))
    .at("2026-11-08T00:00:00Z".parse().expect("a time"));

    // RDAP fixture for ace4-norecord.com omits the registration event; WHOIS provides it.
    let Outcome::Done(verified) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "ace4-norecord.com"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(verified.error, None);
    assert_eq!(verified.details.lookup_protocol.as_deref(), Some("whois"));
    assert_eq!(verified.details.age_created_in_days.as_deref(), Some("7"));
    assert_eq!(verified.analyzed.tags, [TAG]);

    // When both RDAP and WHOIS fail, NrdAnalyzer fails open and keeps the suspect:nrd hit.
    let Outcome::Done(unverified) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.not-a-tld"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    let err = unverified.error.as_deref().expect("combined error");
    assert!(err.starts_with("rdap: no RDAP service for TLD:"), "{err}");
    assert!(
        err.ends_with("; whois: no WHOIS server for TLD \"not-a-tld\""),
        "{err}"
    );
    assert_eq!(unverified.analyzed.tags, [TAG]);
}

#[test]
fn nrd_init_rejects_invalid_whois_server_settings() {
    for bad in ["whois-relay.example.com:4343", "10.0.1.50:43", ""] {
        assert!(
            Harness::<NrdAnalyzer>::with_settings(json!({
                "whois_server": bad,
            }))
            .is_err(),
            "NrdAnalyzer::init should reject whois_server={bad:?}"
        );
    }

    assert!(
        Harness::<NrdAnalyzer>::with_settings(json!({
            "whois_fallback": false,
            "whois_server": "10.0.1.50:4343",
        }))
        .is_ok(),
        "whois_server is ignored when whois_fallback is false"
    );
}
