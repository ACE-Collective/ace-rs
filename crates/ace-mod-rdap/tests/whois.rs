//! Offline tests for port-43 WHOIS fallback in `RdapAnalyzer` and `CreationDates`.
//!
//! All tests talk only to local loopback TCP listeners and `HttpReplay`; nothing reaches the
//! internet. Fixtures under `tests/recordings/whois/` are hand-written in the shape of IANA,
//! EDUCAUSE (`.edu`), DENIC (`.de`), and Verisign (`.com`) port-43 WHOIS responses.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ace_mod_rdap::{CreationDates, MANIFEST, RdapAnalyzer};
use ace_results::ObservableKind;
use ace_sdk::http::HttpClient;
use ace_sdk::{ModuleError, Outcome, Sandbox};
use ace_testkit::reference::dumps_dir;
use ace_testkit::replay::{Answer, HttpReplay, Recording};
use ace_testkit::{Harness, HarnessError};
use chrono::{DateTime, Utc};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// A local loopback TCP server speaking port-43 WHOIS (line-in, text-out, close).
struct FakeWhois {
    addr: SocketAddr,
    queries: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl FakeWhois {
    async fn start(responses: HashMap<String, String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        let queries = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&queries);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    continue;
                }
                let query = line.trim().to_owned();
                if let Ok(mut guard) = recorded.lock() {
                    guard.push(query.clone());
                }
                let reply = responses
                    .get(&query.to_ascii_lowercase())
                    .or_else(|| responses.get("*"))
                    .cloned()
                    .unwrap_or_default();
                let mut stream = reader.into_inner();
                // Client may close early on truncation; ignore write errors in the test stub.
                drop(stream.write_all(reply.as_bytes()).await);
                drop(stream.shutdown().await);
            }
        });
        FakeWhois {
            addr,
            queries,
            task,
        }
    }

    async fn start_sequence(replies: Vec<String>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        let queries = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&queries);
        let queue = Arc::new(Mutex::new(VecDeque::from(replies)));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    continue;
                }
                let query = line.trim().to_owned();
                if let Ok(mut guard) = recorded.lock() {
                    guard.push(query);
                }
                let reply = queue
                    .lock()
                    .ok()
                    .and_then(|mut q| q.pop_front())
                    .unwrap_or_default();
                let mut stream = reader.into_inner();
                // Client may close early on truncation; ignore write errors in the test stub.
                drop(stream.write_all(reply.as_bytes()).await);
                drop(stream.shutdown().await);
            }
        });
        FakeWhois {
            addr,
            queries,
            task,
        }
    }

    fn addr_str(&self) -> String {
        self.addr.to_string()
    }

    fn queries(&self) -> Vec<String> {
        self.queries.lock().expect("lock").clone()
    }
}

impl Drop for FakeWhois {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn recording(name: &str) -> String {
    let path = ace_testkit::manifest_dir()
        .join("tests/recordings/whois")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

async fn rdap_replay_with(extra: Recording) -> HttpReplay {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let recorded = Recording::load(&dumps_dir().join("rdap_analyzer/fqdn_example.com.http"))
        .expect("the recording loads")
        .rewriting(&["https://data.iana.org/"]);
    HttpReplay::serve_on(listener, vec![extra, recorded], None)
        .await
        .expect("serves")
}

async fn rdap_replay() -> HttpReplay {
    rdap_replay_with(Recording::new()).await
}

fn json_answer(status: u16, body: &serde_json::Value) -> Answer {
    Answer::new(status, serde_json::to_vec(body).expect("json"))
        .content_type("application/rdap+json")
}

fn fixed_now() -> DateTime<Utc> {
    "2026-11-02T15:28:28Z".parse().expect("valid time")
}

#[test]
fn rdap_manifest_declares_whois_port_43() {
    let Sandbox::Network { tcp_ports } = MANIFEST.sandbox else {
        panic!("expected a network sandbox for rdap_analyzer");
    };
    assert!(
        tcp_ports.contains(&443) && tcp_ports.contains(&43),
        "expected ports 443 and 43 in rdap_analyzer manifest, got {tcp_ports:?}"
    );
}

#[tokio::test]
async fn edu_domain_without_rdap_endpoint_falls_back_to_whois() {
    let replay = rdap_replay().await;
    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        recording("educause_example_edu.txt"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "edu".to_owned(),
        format!(
            "% IANA WHOIS server\nrefer:        {}\n",
            educause.addr_str()
        ),
    )]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness")
    .at(fixed_now());

    // Subdomains reduce to the registrable domain before WHOIS fallback too.
    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "portal.example.edu"))
        .await
        .expect("runs");
    let Outcome::Done(result) = outcome else {
        panic!("expected Done, got {outcome:?}");
    };

    assert_eq!(result.error, None);
    assert_eq!(result.details.lookup_protocol.as_deref(), Some("whois"));
    let rdap_err = result
        .details
        .rdap_attempt_error
        .as_deref()
        .expect("records RDAP error");
    assert!(rdap_err.contains("no RDAP service for TLD"), "{rdap_err}");
    assert_eq!(result.details.domain_name.as_deref(), Some("EXAMPLE.EDU"));
    assert_eq!(result.details.registrar, None);
    assert_eq!(
        result.details.name_servers.as_deref(),
        Some(&["NS1.EXAMPLE.EDU".to_owned(), "NS2.EXAMPLE.EDU".to_owned()][..])
    );
    assert_eq!(
        result.details.emails.as_deref(),
        Some(
            &[
                "hostmaster@example.edu".to_owned(),
                "noc@example.edu".to_owned()
            ][..]
        )
    );
    assert_eq!(
        result.details.datetime_created.as_deref(),
        Some("1985-05-23 00:00:00")
    );
    assert_eq!(result.details.age_created_in_days.as_deref(), Some("15138"));
    assert_eq!(
        result.details.datetime_of_last_update.as_deref(),
        Some("2024-10-15 00:00:00")
    );
    assert_eq!(
        result.details.age_last_updated_in_days.as_deref(),
        Some("748")
    );
    assert_eq!(
        result.details.datetime_expiration.as_deref(),
        Some("2026-07-31 00:00:00")
    );
    assert_eq!(
        result.summary.as_deref(),
        Some(
            "RDAP Analysis (whois fallback): created: 15138 day(s) ago, last updated: 748 day(s) \
             ago, nameservers: (NS1.EXAMPLE.EDU, NS2.EXAMPLE.EDU), emails: \
             (hostmaster@example.edu, noc@example.edu)"
        )
    );
    assert_eq!(iana.queries(), ["edu"]);
    assert_eq!(educause.queries(), ["example.edu"]);
}

#[tokio::test]
async fn rdap_404_skips_whois_in_analyzer_and_creation_dates() {
    let replay = rdap_replay().await;
    let iana = FakeWhois::start(HashMap::new()).await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "no-such-domain-here.com"))
        .await
        .expect("runs");
    let Outcome::Done(result) = outcome else {
        panic!("expected Done");
    };
    assert_eq!(result.error, None);
    assert!(result.details.not_found.is_some());
    assert!(
        iana.queries().is_empty(),
        "WHOIS must not run after RDAP 404, got {:?}",
        iana.queries()
    );

    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(
        client,
        &replay.local_url("https://data.iana.org/rdap/"),
        Duration::from_secs(60),
    )
    .with_whois(&iana.addr_str(), Duration::from_secs(5));
    let lookup = dates
        .lookup("no-such-domain-here.com")
        .await
        .expect("lookup");
    assert_eq!(lookup.created, None);
    assert_eq!(lookup.protocol, None);
    assert!(
        lookup
            .error
            .as_deref()
            .is_some_and(|e| e.starts_with("rdap: domain not found:")),
        "{lookup:?}"
    );
    assert!(
        iana.queries().is_empty(),
        "CreationDates must not query WHOIS after RDAP 404, got {:?}",
        iana.queries()
    );
}

#[tokio::test]
async fn whois_authoritative_not_found_is_recorded_without_error() {
    let replay = rdap_replay().await;
    let denic = FakeWhois::start(HashMap::from([(
        "unregistered-xyz.de".to_owned(),
        recording("denic_not_found.txt"),
    )]))
    .await;
    let educause = FakeWhois::start(HashMap::from([(
        "no-such-school.edu".to_owned(),
        recording("educause_not_found.txt"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([
        ("de".to_owned(), format!("refer: {}\n", denic.addr_str())),
        (
            "edu".to_owned(),
            format!("refer: {}\n", educause.addr_str()),
        ),
    ]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let Outcome::Done(de_result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "unregistered-xyz.de"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(de_result.error, None);
    assert_eq!(de_result.details.lookup_protocol, None);
    assert_eq!(
        de_result.details.not_found.as_deref(),
        Some("whois: domain not found: Domain: unregistered-xyz.de")
    );
    assert_eq!(
        de_result.summary.as_deref(),
        Some("RDAP Analysis: whois: domain not found: Domain: unregistered-xyz.de")
    );

    let Outcome::Done(edu_result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "no-such-school.edu"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(edu_result.error, None);
    assert_eq!(
        edu_result.details.not_found.as_deref(),
        Some("whois: domain not found: NO MATCH: no-such-school.edu")
    );
}

#[tokio::test]
async fn both_rdap_and_whois_failing_records_combined_error() {
    let replay = rdap_replay().await;
    let iana = FakeWhois::start(HashMap::from([(
        "not-a-tld".to_owned(),
        "% IANA WHOIS server\n% This query returned 0 objects\n".to_owned(),
    )]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.not-a-tld"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(result.details.lookup_protocol, None);
    assert_eq!(result.details.not_found, None);
    let err = result.error.as_deref().expect("combined error");
    assert!(err.starts_with("rdap: no RDAP service for TLD:"), "{err}");
    assert!(
        err.ends_with("; whois: no WHOIS server for TLD \"not-a-tld\""),
        "{err}"
    );
    assert_eq!(
        result.summary.as_deref(),
        Some(format!("RDAP Analysis: error: {err}").as_str())
    );
}

#[tokio::test]
async fn rdap_server_500_and_503_fall_back_to_whois_with_thin_referral() {
    let registrar = FakeWhois::start(HashMap::from([(
        "example-thin.com".to_owned(),
        recording("registrar_example_thin_com.txt"),
    )]))
    .await;
    let verisign = FakeWhois::start(HashMap::from([(
        "example-thin.com".to_owned(),
        recording("verisign_thin_com.txt").replace("{{REGISTRAR_WHOIS}}", &registrar.addr_str()),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "com".to_owned(),
        format!("refer: {}\n", verisign.addr_str()),
    )]))
    .await;

    for status in [500u16, 503u16] {
        let replay = rdap_replay_with(Recording::new().answer(
            "GET",
            "https://rdap.verisign.com/com/v1/domain/example-thin.com",
            json_answer(
                status,
                &json!({"errorCode": status, "title": "server error"}),
            ),
        ))
        .await;
        let harness = Harness::<RdapAnalyzer>::with_settings(json!({
            "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
            "whois_server": iana.addr_str(),
        }))
        .expect("harness")
        .at(fixed_now());

        let Outcome::Done(result) = harness
            .run_lookup(harness.observable(ObservableKind::Fqdn, "example-thin.com"))
            .await
            .expect("WHOIS fallback answers when RDAP returns 500 or 503")
        else {
            panic!("expected Done");
        };
        assert_eq!(result.error, None);
        assert_eq!(result.details.lookup_protocol.as_deref(), Some("whois"));
        assert!(result.details.rdap_attempt_error.is_some());
        assert_eq!(
            result.details.domain_name.as_deref(),
            Some("EXAMPLE-THIN.COM")
        );
        assert_eq!(
            result.details.registrar.as_deref(),
            Some("Example Registrar, Inc.")
        );
        assert_eq!(
            result.details.datetime_created.as_deref(),
            Some("2026-10-20 04:00:00+00:00")
        );
        // Merged nameservers and registrar abuse email from the thin-registry referral.
        assert_eq!(
            result.details.name_servers.as_deref(),
            Some(
                &[
                    "NS1.EXAMPLE-THIN.COM".to_owned(),
                    "NS2.EXAMPLE-THIN.COM".to_owned(),
                    "NS3.EXAMPLE-THIN.COM".to_owned(),
                ][..]
            )
        );
        assert_eq!(
            result.details.emails.as_deref(),
            Some(&["abuse@example-registrar.test".to_owned()][..])
        );
    }
    assert_eq!(registrar.queries().len(), 2);
}

#[tokio::test]
async fn rdap_response_without_registration_date_keeps_rdap_in_analyzer_but_falls_back_in_creation_dates()
 {
    let replay = rdap_replay_with(Recording::new().answer(
        "GET",
        "https://rdap.verisign.com/com/v1/domain/no-date.com",
        json_answer(
            200,
            &json!({
                "objectClassName": "domain",
                "ldhName": "NO-DATE.COM",
                "nameservers": [{"objectClassName": "nameserver", "ldhName": "NS1.NO-DATE.COM"}],
                "events": []
            }),
        ),
    ))
    .await;

    let registry = FakeWhois::start(HashMap::from([(
        "no-date.com".to_owned(),
        "Domain Name: NO-DATE.COM\nCreation Date: 2026-10-15T12:00:00Z\n".to_owned(),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "com".to_owned(),
        format!("refer: {}\n", registry.addr_str()),
    )]))
    .await;

    // RdapAnalyzer keeps the RDAP metadata without invoking WHOIS, matching ace3.
    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness")
    .at(fixed_now());
    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "no-date.com"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(result.details.lookup_protocol.as_deref(), Some("rdap"));
    assert_eq!(result.details.datetime_created, None);
    assert_eq!(result.details.domain_name.as_deref(), Some("NO-DATE.COM"));
    assert!(
        iana.queries().is_empty(),
        "RdapAnalyzer should not query WHOIS when RDAP succeeds without events"
    );

    // CreationDates (used by nrd_analyzer) falls back to WHOIS when RDAP omits registration date,
    // and memoizes the successful WHOIS result.
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(
        client,
        &replay.local_url("https://data.iana.org/rdap/"),
        Duration::from_secs(60),
    )
    .with_whois(&iana.addr_str(), Duration::from_secs(5));

    let first = dates.lookup("no-date.com").await.expect("lookup");
    assert_eq!(first.protocol, Some("whois"));
    assert_eq!(first.error, None);
    assert_eq!(
        first.created.map(|d| d.isoformat()).as_deref(),
        Some("2026-10-15 12:00:00+00:00")
    );
    assert_eq!(iana.queries(), ["com"]);
    assert_eq!(registry.queries(), ["no-date.com"]);

    // Second lookup comes from the memo without touching WHOIS again.
    let second = dates.lookup("no-date.com").await.expect("memoized");
    assert_eq!(second, first);
    assert_eq!(registry.queries(), ["no-date.com"]);
}

#[tokio::test]
async fn creation_dates_falls_back_to_whois_on_edu_and_reports_missing_date_without_memoizing() {
    let replay = rdap_replay().await;
    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        recording("educause_example_edu.txt"),
    )]))
    .await;
    let denic = FakeWhois::start(HashMap::from([(
        "example.de".to_owned(),
        recording("denic_example_de.txt"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([
        (
            "edu".to_owned(),
            format!("refer: {}\n", educause.addr_str()),
        ),
        ("de".to_owned(), format!("refer: {}\n", denic.addr_str())),
    ]))
    .await;

    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(
        client,
        &replay.local_url("https://data.iana.org/rdap/"),
        Duration::from_secs(60),
    )
    .with_whois(&iana.addr_str(), Duration::from_secs(5));

    let edu = dates.lookup("example.edu").await.expect("edu lookup");
    assert_eq!(edu.protocol, Some("whois"));
    assert_eq!(edu.error, None);
    assert_eq!(
        edu.created.map(|d| d.isoformat()).as_deref(),
        Some("1985-05-23 00:00:00")
    );

    // DENIC's response has no creation date: CreationDates reports both errors and does not memoize.
    let de1 = dates.lookup("example.de").await.expect("de lookup 1");
    assert_eq!(de1.created, None);
    assert_eq!(de1.protocol, None);
    let err = de1.error.as_deref().expect("error");
    assert!(err.starts_with("rdap: no RDAP service for TLD:"), "{err}");
    assert!(
        err.ends_with("; whois: no creation date in result"),
        "{err}"
    );
    let _de2 = dates.lookup("example.de").await.expect("de lookup 2");
    // TLD referral for `de` is cached at IANA, while DENIC itself is queried twice because failures
    // are not memoized.
    assert_eq!(
        iana.queries().iter().filter(|q| q.as_str() == "de").count(),
        1
    );
    assert_eq!(denic.queries(), ["example.de", "example.de"]);
}

#[tokio::test]
async fn creation_dates_unavailable_rdap_and_failed_whois_returns_unavailable() {
    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(client, "http://127.0.0.1:9/rdap/", Duration::from_secs(60))
        .with_whois("127.0.0.1:9", Duration::from_secs(5));

    let err = dates
        .lookup("example.com")
        .await
        .expect_err("both RDAP and WHOIS unreachable");
    assert!(matches!(err, ModuleError::Unavailable(_)), "{err}");
}

#[tokio::test]
async fn thin_registry_referral_failure_keeps_registry_response() {
    let verisign = FakeWhois::start(HashMap::from([(
        "example-thin.com".to_owned(),
        recording("verisign_thin_com.txt").replace("{{REGISTRAR_WHOIS}}", "127.0.0.1:9"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "com".to_owned(),
        format!("refer: {}\n", verisign.addr_str()),
    )]))
    .await;
    let replay = rdap_replay_with(Recording::new().answer(
        "GET",
        "https://rdap.verisign.com/com/v1/domain/example-thin.com",
        json_answer(500, &json!({"errorCode": 500})),
    ))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness")
    .at(fixed_now());

    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example-thin.com"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(result.error, None);
    assert_eq!(result.details.lookup_protocol.as_deref(), Some("whois"));
    assert_eq!(
        result.details.domain_name.as_deref(),
        Some("EXAMPLE-THIN.COM")
    );
    assert_eq!(
        result.details.datetime_created.as_deref(),
        Some("2026-10-20 04:00:00+00:00")
    );
    assert_eq!(
        result.details.name_servers.as_deref(),
        Some(
            &[
                "NS1.EXAMPLE-THIN.COM".to_owned(),
                "NS2.EXAMPLE-THIN.COM".to_owned()
            ][..]
        )
    );
}

#[tokio::test]
async fn unreachable_rdap_bootstrap_succeeds_via_whois_fallback() {
    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        recording("educause_example_edu.txt"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "edu".to_owned(),
        format!("refer: {}\n", educause.addr_str()),
    )]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": "http://127.0.0.1:9/rdap/",
        "whois_server": iana.addr_str(),
    }))
    .expect("harness")
    .at(fixed_now());

    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.edu"))
        .await
        .expect("WHOIS answers when RDAP bootstrap is unreachable")
    else {
        panic!("expected Done");
    };
    assert_eq!(result.error, None);
    assert_eq!(result.details.lookup_protocol.as_deref(), Some("whois"));
    assert!(
        result
            .details
            .rdap_attempt_error
            .as_deref()
            .is_some_and(|e| e.starts_with("bootstrap failed:")),
        "{:?}",
        result.details.rdap_attempt_error
    );
    assert_eq!(result.details.domain_name.as_deref(), Some("EXAMPLE.EDU"));
}

#[tokio::test]
async fn whois_rate_limit_or_empty_response_is_recorded_as_failure() {
    let replay = rdap_replay().await;
    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        "Query rate limit exceeded. Try again later.\n".to_owned(),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([(
        "edu".to_owned(),
        format!("refer: {}\n", educause.addr_str()),
    )]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.edu"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(result.details.lookup_protocol, None);
    assert_eq!(result.details.not_found, None);
    let err = result.error.as_deref().expect("error");
    assert!(
        err.ends_with("; whois: Query rate limit exceeded. Try again later."),
        "{err}"
    );
}

#[tokio::test]
async fn whois_fallback_false_disables_whois() {
    let replay = rdap_replay().await;
    let iana = FakeWhois::start(HashMap::new()).await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_fallback": false,
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.edu"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert!(iana.queries().is_empty());
    let err = result.error.as_deref().expect("rdap-only error");
    assert!(err.starts_with("rdap: no RDAP service for TLD:"), "{err}");
    assert!(!err.contains("; whois:"), "{err}");
}

#[tokio::test]
async fn root_whois_empty_eof_and_rate_limit_do_not_poison_tld_cache() {
    let replay = rdap_replay().await;
    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        recording("educause_example_edu.txt"),
    )]))
    .await;
    let iana = FakeWhois::start_sequence(vec![
        // 1st query: immediate empty EOF from root WHOIS.
        String::new(),
        // 2nd query: rate-limit banner from root WHOIS.
        "% Connection limit exceeded. Please try again later.\n".to_owned(),
        // 3rd query: healthy referral.
        format!(
            "% IANA WHOIS server\nrefer:        {}\n",
            educause.addr_str()
        ),
        // 4th query (for `.aq`): authoritative IANA domain record without a `refer:` line.
        "% IANA WHOIS server\ndomain:       AQ\nstatus:       ACTIVE\n".to_owned(),
    ])
    .await;

    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(
        client,
        &replay.local_url("https://data.iana.org/rdap/"),
        Duration::from_secs(24 * 3600),
    )
    .with_whois(&iana.addr_str(), Duration::from_secs(5));

    // Empty EOF fails without caching None.
    let first = dates.lookup("example.edu").await.expect("first lookup");
    assert_eq!(first.created, None);
    let err1 = first.error.as_deref().expect("eof error");
    assert!(
        !err1.contains("no WHOIS server for TLD"),
        "empty EOF must not be treated as authoritative missing TLD: {err1}"
    );

    // Rate-limit banner also fails without caching None.
    let second = dates.lookup("example.edu").await.expect("second lookup");
    assert_eq!(second.created, None);
    let err2 = second.error.as_deref().expect("rate-limit error");
    assert!(
        err2.contains("Connection limit exceeded"),
        "expected rate-limit banner in error, got: {err2}"
    );

    // Next lookup retries IANA, gets the referral, and recovers.
    let third = dates.lookup("example.edu").await.expect("third lookup");
    assert_eq!(third.protocol, Some("whois"));
    assert_eq!(third.error, None);
    assert_eq!(
        third.created.map(|d| d.isoformat()).as_deref(),
        Some("1985-05-23 00:00:00")
    );
    assert_eq!(iana.queries(), ["edu", "edu", "edu"]);

    // Authoritative IANA domain record without `refer:` is cached as no WHOIS server for TLD.
    let aq1 = dates.lookup("example.aq").await.expect("aq lookup 1");
    assert_eq!(aq1.created, None);
    assert!(
        aq1.error
            .as_deref()
            .is_some_and(|e| e.ends_with("; whois: no WHOIS server for TLD \"aq\"")),
        "{aq1:?}"
    );
    let aq2 = dates.lookup("other.aq").await.expect("aq lookup 2");
    assert!(
        aq2.error
            .as_deref()
            .is_some_and(|e| e.ends_with("; whois: no WHOIS server for TLD \"aq\"")),
        "{aq2:?}"
    );
    assert_eq!(
        iana.queries().iter().filter(|q| q.as_str() == "aq").count(),
        1,
        "authoritative no-referral reply should be cached"
    );
}

#[tokio::test]
async fn whois_error_banner_or_referral_disclaimer_with_email_is_not_found_result() {
    let replay = rdap_replay_with(Recording::new().answer(
        "GET",
        "https://rdap.verisign.com/com/v1/domain/missing-after-refer.com",
        json_answer(500, &json!({"errorCode": 500})),
    ))
    .await;

    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        "Query rate limit exceeded. Contact abuse@registry.example.\n".to_owned(),
    )]))
    .await;
    let registrar = FakeWhois::start(HashMap::from([(
        "missing-after-refer.com".to_owned(),
        "No match for \"MISSING-AFTER-REFER.COM\".\n".to_owned(),
    )]))
    .await;
    let registry = FakeWhois::start(HashMap::from([(
        "missing-after-refer.com".to_owned(),
        format!(
            "Questions? Contact help@registry.example.\nRegistrar WHOIS Server: {}\n",
            registrar.addr_str()
        ),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([
        (
            "edu".to_owned(),
            format!("refer: {}\n", educause.addr_str()),
        ),
        (
            "com".to_owned(),
            format!("refer: {}\n", registry.addr_str()),
        ),
    ]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    // Rate-limit reply mentioning an email must be recorded as a failure, not a cached Found.
    let Outcome::Done(rate_limited) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.edu"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(rate_limited.details.lookup_protocol, None);
    assert_eq!(rate_limited.details.not_found, None);
    let err = rate_limited
        .error
        .as_deref()
        .expect("rate-limit banner with email must fail");
    assert!(
        err.ends_with("; whois: Query rate limit exceeded. Contact abuse@registry.example."),
        "{err}"
    );

    // Referral disclaimer email followed by registrar No match must be recorded as NotFound.
    let Outcome::Done(not_found) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "missing-after-refer.com"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    assert_eq!(not_found.error, None);
    assert_eq!(not_found.details.lookup_protocol, None);
    assert_eq!(
        not_found.details.not_found.as_deref(),
        Some("whois: domain not found: No match for \"MISSING-AFTER-REFER.COM\".")
    );
}

#[test]
fn rdap_init_rejects_invalid_whois_server_settings() {
    for bad in [
        "whois-relay.example.com:4343",
        "10.0.1.50:43",
        "169.254.169.254:43",
        "127.0.0.1:0",
        "http://whois.iana.org",
        "",
    ] {
        let result = Harness::<RdapAnalyzer>::with_settings(json!({
            "whois_server": bad,
        }));
        assert!(
            result.is_err(),
            "RdapAnalyzer::init should reject whois_server={bad:?}"
        );
    }

    for good in ["whois.iana.org:43", "whois.iana.org", "127.0.0.1:4343"] {
        assert!(
            Harness::<RdapAnalyzer>::with_settings(json!({
                "whois_server": good,
            }))
            .is_ok(),
            "RdapAnalyzer::init should accept whois_server={good:?}"
        );
    }

    assert!(
        Harness::<RdapAnalyzer>::with_settings(json!({
            "whois_fallback": false,
            "whois_server": "10.0.1.50:4343",
        }))
        .is_ok(),
        "whois_server is ignored when whois_fallback is false"
    );
}

#[tokio::test]
async fn rejected_root_whois_referral_logs_warning() {
    let replay = rdap_replay().await;
    // Loopback root WHOIS returns a DNS hostname referral, which loopback_mode rejects.
    let iana = FakeWhois::start(HashMap::from([(
        "edu".to_owned(),
        "refer: whois.educause.edu\n".to_owned(),
    )]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let logs = ace_testkit::LogCapture::this_thread();
    let Outcome::Done(result) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.edu"))
        .await
        .expect("runs")
    else {
        panic!("expected Done");
    };
    let text = logs.text();

    let err = result.error.as_deref().expect("error");
    assert!(
        err.ends_with("; whois: no WHOIS server for TLD \"edu\""),
        "{err}"
    );
    assert!(
        text.contains("WARN")
            && text.contains("rejected root WHOIS TLD referral target")
            && text.contains("tld=\"edu\"")
            && text.contains("referral=whois.educause.edu")
            && text.contains("loopback_mode=true"),
        "expected WARN log for rejected root referral, got:\n{text}"
    );
}

#[tokio::test]
async fn whois_rejects_domain_injection_before_contacting_server() {
    let replay = rdap_replay().await;
    let iana = FakeWhois::start(HashMap::new()).await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    for bad_domain in [
        "example.not-a-tld\r\nINJECTED",
        "example.not-a-tld\0null",
        "example.not-a-tld extra",
    ] {
        let Outcome::Done(result) = harness
            .run_lookup(harness.observable(ObservableKind::Fqdn, bad_domain))
            .await
            .expect("runs")
        else {
            panic!("expected Done for {bad_domain:?}");
        };
        let err = result.error.as_deref().expect("injection error");
        assert!(
            err.contains("; whois: invalid domain for WHOIS query:"),
            "expected invalid domain rejection for {bad_domain:?}, got: {err}"
        );
    }
    assert!(
        iana.queries().is_empty(),
        "invalid domains must be rejected before contacting WHOIS, got {:?}",
        iana.queries()
    );
}

#[tokio::test]
async fn whois_stops_on_referral_cycle_and_enforces_max_referral_hops() {
    let replay = rdap_replay().await;

    // Cycle: A -> B -> A. Bind both listeners first so each server knows the other's address.
    let a_listener = TcpListener::bind("127.0.0.1:0").await.expect("binds a");
    let a_addr = a_listener.local_addr().expect("a addr");
    let b_listener = TcpListener::bind("127.0.0.1:0").await.expect("binds b");
    let b_addr = b_listener.local_addr().expect("b addr");
    let a_queries = Arc::new(Mutex::new(Vec::new()));
    let b_queries = Arc::new(Mutex::new(Vec::new()));

    let a_q = Arc::clone(&a_queries);
    let a_task = tokio::spawn(async move {
        while let Ok((stream, _)) = a_listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_err() {
                continue;
            }
            a_q.lock().expect("lock").push(line.trim().to_owned());
            let mut stream = reader.into_inner();
            let reply = format!("Domain Name: LOOP.CYCLE\nRegistrar WHOIS Server: {b_addr}\n");
            drop(stream.write_all(reply.as_bytes()).await);
            drop(stream.shutdown().await);
        }
    });
    let b_q = Arc::clone(&b_queries);
    let b_task = tokio::spawn(async move {
        while let Ok((stream, _)) = b_listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_err() {
                continue;
            }
            b_q.lock().expect("lock").push(line.trim().to_owned());
            let mut stream = reader.into_inner();
            let reply = format!("Registrar: Cycle Registrar\nRegistrar WHOIS Server: {a_addr}\n");
            drop(stream.write_all(reply.as_bytes()).await);
            drop(stream.shutdown().await);
        }
    });

    // 3-hop chain: hop0 -> hop1 -> hop2 -> hop3 (hop3 exceeds MAX_REFERRALS = 2 and must not run).
    let hop3 = FakeWhois::start(HashMap::from([(
        "deep.chain".to_owned(),
        "Creation Date: 2020-01-01T00:00:00Z\n".to_owned(),
    )]))
    .await;
    let hop2 = FakeWhois::start(HashMap::from([(
        "deep.chain".to_owned(),
        format!(
            "Registrar: Hop Two Registrar\nRegistrar WHOIS Server: {}\n",
            hop3.addr_str()
        ),
    )]))
    .await;
    let hop1 = FakeWhois::start(HashMap::from([(
        "deep.chain".to_owned(),
        format!(
            "Name Server: NS1.DEEP.CHAIN\nRegistrar WHOIS Server: {}\n",
            hop2.addr_str()
        ),
    )]))
    .await;
    let hop0 = FakeWhois::start(HashMap::from([(
        "deep.chain".to_owned(),
        format!(
            "Domain Name: DEEP.CHAIN\nRegistrar WHOIS Server: {}\n",
            hop1.addr_str()
        ),
    )]))
    .await;

    let iana = FakeWhois::start(HashMap::from([
        ("cycle".to_owned(), format!("refer: {a_addr}\n")),
        ("chain".to_owned(), format!("refer: {}\n", hop0.addr_str())),
    ]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");

    let Outcome::Done(cycle_res) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "loop.cycle"))
        .await
        .expect("cycle runs")
    else {
        panic!("expected Done for cycle");
    };
    a_task.abort();
    b_task.abort();
    assert_eq!(cycle_res.error, None);
    assert_eq!(cycle_res.details.domain_name.as_deref(), Some("LOOP.CYCLE"));
    assert_eq!(
        cycle_res.details.registrar.as_deref(),
        Some("Cycle Registrar")
    );
    assert_eq!(*a_queries.lock().expect("lock"), ["loop.cycle"]);
    assert_eq!(*b_queries.lock().expect("lock"), ["loop.cycle"]);

    let Outcome::Done(chain_res) = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "deep.chain"))
        .await
        .expect("chain runs")
    else {
        panic!("expected Done for chain");
    };
    assert_eq!(chain_res.error, None);
    assert_eq!(chain_res.details.domain_name.as_deref(), Some("DEEP.CHAIN"));
    assert_eq!(
        chain_res.details.name_servers.as_deref(),
        Some(&["NS1.DEEP.CHAIN".to_owned()][..])
    );
    assert_eq!(
        chain_res.details.registrar.as_deref(),
        Some("Hop Two Registrar")
    );
    assert_eq!(chain_res.details.datetime_created, None);
    assert_eq!(hop0.queries(), ["deep.chain"]);
    assert_eq!(hop1.queries(), ["deep.chain"]);
    assert_eq!(hop2.queries(), ["deep.chain"]);
    assert!(
        hop3.queries().is_empty(),
        "3rd referral hop must not be queried, got {:?}",
        hop3.queries()
    );
}

#[tokio::test]
async fn public_ip_skips_whois_on_rdap_failure_and_unavailability() {
    let iana = FakeWhois::start(HashMap::new()).await;

    // Failing RDAP: ipv4 bootstrap has no matching service for 93.184.216.34.
    let replay = rdap_replay_with(Recording::new().answer(
        "GET",
        "https://data.iana.org/rdap/ipv4.json",
        json_answer(
            200,
            &json!({"version": "1.0", "publication": "2026-01-01T00:00:00Z", "services": []}),
        ),
    ))
    .await;
    let failing_harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");
    let Outcome::Done(failed) = failing_harness
        .run_lookup(failing_harness.observable(ObservableKind::Ip, "93.184.216.34"))
        .await
        .expect("runs")
    else {
        panic!("expected Done on missing IP RDAP service");
    };
    let err = failed.error.as_deref().expect("RDAP IP error");
    assert!(
        err.starts_with("rdap: no RDAP service for address:"),
        "{err}"
    );
    assert!(
        !err.contains("; whois:"),
        "IP must not fall back to WHOIS: {err}"
    );

    // Unavailable RDAP: unreachable bootstrap returns Unavailable without touching WHOIS.
    let unavail_harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": "http://127.0.0.1:9/rdap/",
        "whois_server": iana.addr_str(),
    }))
    .expect("harness");
    let err = unavail_harness
        .run_lookup(unavail_harness.observable(ObservableKind::Ip, "93.184.216.34"))
        .await
        .expect_err("unreachable RDAP bootstrap should fail as Unavailable");
    assert!(
        matches!(err, HarnessError::Module(ModuleError::Unavailable(_))),
        "{err}"
    );

    assert!(
        iana.queries().is_empty(),
        "public IP lookups must never query WHOIS, got {:?}",
        iana.queries()
    );
}

#[tokio::test]
async fn creation_dates_handles_rdap_503_via_whois_and_whois_not_found() {
    let replay = rdap_replay_with(Recording::new().answer(
        "GET",
        "https://rdap.verisign.com/com/v1/domain/fallback-503.com",
        json_answer(
            503,
            &json!({"errorCode": 503, "title": "service unavailable"}),
        ),
    ))
    .await;
    let com_whois = FakeWhois::start(HashMap::from([(
        "fallback-503.com".to_owned(),
        "Domain Name: FALLBACK-503.COM\nCreation Date: 2026-10-15T12:00:00Z\n".to_owned(),
    )]))
    .await;
    let denic = FakeWhois::start(HashMap::from([(
        "unregistered-xyz.de".to_owned(),
        recording("denic_not_found.txt"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([
        (
            "com".to_owned(),
            format!("refer: {}\n", com_whois.addr_str()),
        ),
        ("de".to_owned(), format!("refer: {}\n", denic.addr_str())),
    ]))
    .await;

    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(
        client,
        &replay.local_url("https://data.iana.org/rdap/"),
        Duration::from_secs(60),
    )
    .with_whois(&iana.addr_str(), Duration::from_secs(5));

    let logs = ace_testkit::LogCapture::this_thread();
    let ok = dates
        .lookup("fallback-503.com")
        .await
        .expect("WHOIS answers when RDAP returns 503");
    let log_text = logs.text();
    assert_eq!(ok.protocol, Some("whois"));
    assert_eq!(ok.error, None);
    assert_eq!(
        ok.created.map(|d| d.isoformat()).as_deref(),
        Some("2026-10-15 12:00:00+00:00")
    );
    assert!(
        log_text.contains("INFO")
            && log_text.contains("verified domain creation date via WHOIS fallback"),
        "expected CreationDates fallback INFO log, got:\n{log_text}"
    );

    let not_found = dates
        .lookup("unregistered-xyz.de")
        .await
        .expect("WHOIS not-found returns CreationLookup");
    assert_eq!(not_found.created, None);
    assert_eq!(not_found.protocol, None);
    let err = not_found.error.as_deref().expect("error");
    assert!(err.starts_with("rdap: no RDAP service for TLD:"), "{err}");
    assert!(
        err.ends_with("; whois: Domain: unregistered-xyz.de"),
        "{err}"
    );
}

#[tokio::test]
async fn whois_fallback_and_retry_logs_are_emitted() {
    let replay = rdap_replay_with(Recording::new().answer(
        "GET",
        "https://rdap.verisign.com/com/v1/domain/example-thin.com",
        json_answer(503, &json!({"errorCode": 503})),
    ))
    .await;
    let educause = FakeWhois::start(HashMap::from([(
        "example.edu".to_owned(),
        recording("educause_example_edu.txt"),
    )]))
    .await;
    let verisign = FakeWhois::start(HashMap::from([(
        "example-thin.com".to_owned(),
        recording("verisign_thin_com.txt").replace("{{REGISTRAR_WHOIS}}", "127.0.0.1:9"),
    )]))
    .await;
    let iana = FakeWhois::start(HashMap::from([
        (
            "edu".to_owned(),
            format!("refer: {}\n", educause.addr_str()),
        ),
        (
            "com".to_owned(),
            format!("refer: {}\n", verisign.addr_str()),
        ),
    ]))
    .await;

    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_server": iana.addr_str(),
    }))
    .expect("harness")
    .at(fixed_now());

    // 1. RDAP failed -> WHOIS answered INFO log.
    let logs = ace_testkit::LogCapture::this_thread();
    let _ = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.edu"))
        .await
        .expect("edu runs");
    let text = logs.text();
    assert!(
        text.contains("INFO") && text.contains("RDAP failed; answered via WHOIS fallback"),
        "expected RDAP-failed WHOIS fallback INFO log, got:\n{text}"
    );

    // 2. RDAP unavailable -> WHOIS answered INFO log + thin referral failure WARN log.
    logs.clear();
    let _ = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example-thin.com"))
        .await
        .expect("thin runs");
    let text = logs.text();
    assert!(
        text.contains("WARN")
            && text.contains("WHOIS referral query failed; keeping registry response"),
        "expected referral-failure WARN log, got:\n{text}"
    );
    assert!(
        text.contains("INFO") && text.contains("RDAP unavailable; answered via WHOIS fallback"),
        "expected RDAP-unavailable WHOIS fallback INFO log, got:\n{text}"
    );

    // 3. RDAP unavailable + WHOIS failed WARN log in RdapAnalyzer and CreationDates.
    let failing_harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": "http://127.0.0.1:9/rdap/",
        "whois_server": "127.0.0.1:9",
    }))
    .expect("harness");
    logs.clear();
    let err = failing_harness
        .run_lookup(failing_harness.observable(ObservableKind::Fqdn, "example.com"))
        .await
        .expect_err("both unavailable");
    assert!(
        matches!(err, HarnessError::Module(ModuleError::Unavailable(_))),
        "{err}"
    );
    let text = logs.text();
    assert!(
        text.contains("WARN")
            && text.contains("RDAP unavailable and WHOIS fallback failed; retrying task later"),
        "expected RdapAnalyzer retry WARN log, got:\n{text}"
    );

    let client = HttpClient::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client");
    let dates = CreationDates::new(client, "http://127.0.0.1:9/rdap/", Duration::from_secs(60))
        .with_whois("127.0.0.1:9", Duration::from_secs(5));
    logs.clear();
    let err = dates
        .lookup("example.com")
        .await
        .expect_err("both unavailable");
    assert!(matches!(err, ModuleError::Unavailable(_)), "{err}");
    let text = logs.text();
    assert!(
        text.contains("WARN")
            && text.contains("RDAP unavailable and WHOIS fallback failed; retrying task later"),
        "expected CreationDates retry WARN log, got:\n{text}"
    );
}
