//! What the reference dumps don't show: a domain that doesn't exist, a TLD without RDAP, a
//! subdomain looked up as its registrable domain, an address with no public registration, and a
//! registry that can't be reached. The recordings
//! beside the dumps serve the bootstrap registries; nothing reaches the internet.

use ace_mod_rdap::RdapAnalyzer;
use ace_results::ObservableKind;
use ace_sdk::{ModuleError, Outcome};
use ace_testkit::reference::dumps_dir;
use ace_testkit::replay::{Answer, HttpReplay, Recording};
use ace_testkit::{Harness, HarnessError, LogCapture};
use serde_json::json;

async fn replay() -> HttpReplay {
    HttpReplay::start(
        &dumps_dir().join("rdap_analyzer/fqdn_example.com.http"),
        &["https://data.iana.org/"],
    )
    .await
    .expect("the recording loads")
}

fn harness(replay: &HttpReplay) -> Harness<RdapAnalyzer> {
    Harness::with_settings(json!({
        "bootstrap_url": replay.local_url("https://data.iana.org/rdap/"),
        "whois_fallback": false,
    }))
    .expect("harness")
}

#[tokio::test]
async fn a_domain_the_registry_doesnt_know_is_an_answer_without_a_fallback() {
    let replay = replay().await;
    let harness = harness(&replay);
    // the replay answers 404 for anything it has no recording of
    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "no-such-domain-here.com"))
        .await
        .expect("runs");
    let Outcome::Done(result) = outcome else {
        panic!("expected a result");
    };
    // ace3's `not_found`, an answer rather than an error since its 2b9fcd2c
    let answer = result.details.not_found.as_deref().expect("an answer");
    assert!(
        answer.starts_with("rdap: domain not found: RDAP GET request to "),
        "{answer}"
    );
    assert!(
        answer
            .ends_with("no-such-domain-here.com returned a 404 error, the resource does not exist"),
        "{answer}"
    );
    // an answer, not a failure: ace3 caches it
    assert_eq!(result.error, None);
    assert_eq!(result.details.lookup_protocol, None);
    assert_eq!(result.details.rdap_attempt_error, None);
    assert_eq!(
        replay.unmatched(),
        ["GET https://rdap.verisign.com/com/v1/domain/no-such-domain-here.com"]
    );
    assert!(
        result
            .summary
            .expect("a summary")
            .starts_with("RDAP Analysis: rdap: domain not found")
    );
}

#[tokio::test]
async fn a_tld_without_rdap_records_the_rdap_error() {
    let replay = replay().await;
    let harness = harness(&replay);
    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.not-a-tld"))
        .await
        .expect("runs");
    let Outcome::Done(result) = outcome else {
        panic!("expected a result");
    };
    let attempt = result
        .details
        .rdap_attempt_error
        .as_deref()
        .expect("an RDAP error");
    // whoisit's UnsupportedError, naming the last label, as ace3 records it
    assert_eq!(
        attempt,
        "no RDAP service for TLD: TLD \"not-a-tld\" has no known RDAP endpoint and is unsupported. \
         It may be supported by overrides, try using whoisit.bootstrap(overrides=True)"
    );
    // the lookup failed: the result's error, ace3's `Analysis.error`
    assert_eq!(
        result.error.as_deref(),
        Some(format!("rdap: {attempt}").as_str())
    );
    assert_eq!(
        result.summary.as_deref(),
        Some(format!("RDAP Analysis: error: rdap: {attempt}").as_str())
    );
    assert_eq!(result.details.not_found, None);
    assert_eq!(replay.requested(), ["https://data.iana.org/rdap/dns.json"]);
}

#[tokio::test]
async fn a_subdomain_is_looked_up_as_its_registrable_domain() {
    // ace3's aaa74311: no apex module, no dependency, every fqdn looked up, as its eTLD+1
    let replay = replay().await;
    for subdomain in ["www.example.com", "a.b.EXAMPLE.com."] {
        let module = harness(&replay);
        let outcome = module
            .run_lookup(module.observable(ObservableKind::Fqdn, subdomain))
            .await
            .expect("runs");
        let Outcome::Done(result) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(result.details.lookup_protocol.as_deref(), Some("rdap"));
        assert_eq!(result.details.domain_name.as_deref(), Some("EXAMPLE.COM"));
    }
    assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());

    // a name with no public suffix is looked up itself
    let module = harness(&replay);
    let outcome = module
        .run_lookup(module.observable(ObservableKind::Fqdn, "www.example.not-a-tld"))
        .await
        .expect("runs");
    assert!(matches!(outcome, Outcome::Done(_)), "{outcome:?}");
}

#[tokio::test]
async fn a_private_address_is_skipped() {
    let replay = replay().await;
    let harness = harness(&replay);
    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Ip, "10.1.2.3"))
        .await
        .expect("runs");
    assert!(matches!(outcome, Outcome::Skipped(_)), "{outcome:?}");
    assert!(replay.requested().is_empty());
}

#[tokio::test]
async fn an_unreachable_registry_fails_the_task_as_unavailable() {
    // nothing listens on port 9 of the loopback address
    let harness = Harness::<RdapAnalyzer>::with_settings(json!({
        "bootstrap_url": "http://127.0.0.1:9/rdap/",
        "whois_server": "127.0.0.1:9",
    }))
    .expect("harness");
    let err = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.com"))
        .await
        .expect_err("the registry can't be reached");
    assert!(
        matches!(err, HarnessError::Module(ModuleError::Unavailable(_))),
        "{err}"
    );
}

const RELATED_URL: &str = "https://rdap.registrar.example/domain/example.com";

/// `fqdn_example.com.http` with a `related` link on the registry answer. When `related_answer` is
/// `Some`, the link is rewritten to the replay and answered with it; when `None`, the link is left
/// untouched (for an unreachable loopback address).
async fn replay_with_related(related_href: &str, related_answer: Option<Answer>) -> HttpReplay {
    let rewrite: &[&str] = if related_answer.is_some() {
        &["https://data.iana.org/", "https://rdap.verisign.com/"]
    } else {
        &["https://data.iana.org/"]
    };
    let mut recording = Recording::load(&dumps_dir().join("rdap_analyzer/fqdn_example.com.http"))
        .expect("the recording loads")
        .rewriting(rewrite);
    let registry_url = "https://rdap.verisign.com/com/v1/domain/example.com";
    let mut body: serde_json::Value = serde_json::from_slice(
        &recording
            .recorded("GET", registry_url)
            .expect("the registry answer is recorded")
            .body,
    )
    .expect("registry JSON");
    body["links"]
        .as_array_mut()
        .expect("links array")
        .push(json!({
            "rel": "related",
            "href": related_href,
            "type": "application/rdap+json",
        }));
    recording = recording.answer(
        "GET",
        registry_url,
        Answer::new(200, serde_json::to_vec(&body).expect("JSON"))
            .content_type("application/rdap+json"),
    );
    if let Some(answer) = related_answer {
        recording = recording.answer("GET", related_href, answer);
    }
    HttpReplay::serve(recording).await.expect("serves")
}

/// Runs `example.com` against a registry answer whose `related` link fails, asserts the lookup
/// still returns the registry's result, and returns `(warn_line, expected_related_url)`.
async fn run_related_failure(
    related_href: &str,
    related_answer: Option<Answer>,
) -> (String, String) {
    let expect_replay = related_answer.is_some();
    let replay = replay_with_related(related_href, related_answer).await;
    let harness = harness(&replay);
    let logs = LogCapture::this_thread();
    let outcome = harness
        .run_lookup(harness.observable(ObservableKind::Fqdn, "example.com"))
        .await
        .expect("runs");
    let Outcome::Done(result) = outcome else {
        panic!("expected a result: {outcome:?}");
    };
    assert_eq!(result.error, None);
    assert_eq!(result.details.lookup_protocol.as_deref(), Some("rdap"));
    assert_eq!(result.details.domain_name.as_deref(), Some("EXAMPLE.COM"));
    assert!(replay.unmatched().is_empty(), "{:?}", replay.unmatched());
    if expect_replay {
        assert!(
            replay.requested().iter().any(|u| u == related_href),
            "{:?}",
            replay.requested()
        );
    }

    let expected_related = if expect_replay {
        replay.local_url(related_href)
    } else {
        related_href.to_owned()
    };
    let text = logs.text();
    let warn = text
        .lines()
        .find(|line| line.contains("WARN") && line.contains("related RDAP query"))
        .unwrap_or_else(|| panic!("expected a WARN log for the related query: {text}"))
        .to_owned();
    (warn, expected_related)
}

#[tokio::test]
async fn a_related_404_keeps_the_registry_result_and_logs_domain_url_and_status() {
    let (warn, related) =
        run_related_failure(RELATED_URL, Some(Answer::new(404, "not found"))).await;
    assert!(warn.contains("domain=example.com"), "{warn}");
    assert!(warn.contains(&format!("related={related}")), "{warn}");
    assert!(warn.contains("status=\"not_found\""), "{warn}");
}

#[tokio::test]
async fn a_related_http_error_keeps_the_registry_result_and_logs_domain_url_and_error() {
    let (warn, related) =
        run_related_failure(RELATED_URL, Some(Answer::new(500, "internal error"))).await;
    assert!(warn.contains("domain=example.com"), "{warn}");
    assert!(warn.contains(&format!("related={related}")), "{warn}");
    assert!(
        warn.contains("error=") && warn.contains("500 error"),
        "{warn}"
    );
}

#[tokio::test]
async fn an_unreachable_related_server_keeps_the_registry_result_and_logs_domain_url_and_error() {
    // nothing listens on port 9 of the loopback address
    let unreachable = "http://127.0.0.1:9/domain/example.com";
    let (warn, related) = run_related_failure(unreachable, None).await;
    assert!(warn.contains("domain=example.com"), "{warn}");
    assert!(warn.contains(&format!("related={related}")), "{warn}");
    assert!(
        warn.contains("error=peer unavailable:")
            && warn.contains("127.0.0.1:9")
            && warn.contains("error sending request"),
        "{warn}"
    );
}
