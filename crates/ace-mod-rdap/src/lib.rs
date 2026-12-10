//! The RDAP module, a port of ace3's `RdapAnalyzer` (`saq/modules/rdap.py`) onto ICANN's RDAP
//! library, icann-rdap-common.
//!
//! For a domain it asks the registry's RDAP server about the registrable domain (eTLD+1), and
//! follows a `related` link to the registrar's server as whoisit does; for a public IP address,
//! the regional registry about the network that holds it. IANA's bootstrap registries say which
//! server to ask. Requests go through the SDK's HTTP client.
//!
//! ICANN's client crate, icann-rdap-client, builds its own reqwest client with native-tls and a
//! vendored OpenSSL, so the module uses the library's data model and bootstrap types and makes
//! its requests through `ace_sdk::http::HttpClient`, which verifies certificates with rustls.
//!
//! Every fqdn is looked up, its registrable domain asked about, as in ace3 since its `aaa74311`
//! removed `apex_domain_analyzer`: the module depends on nothing and skips no subdomain.
//!
//! When RDAP cannot answer for a domain (for example a TLD with no RDAP server such as `.edu` or
//! `.de`, a bootstrap error, or an RDAP server error), the module falls back to port-43 WHOIS
//! (`whois`), skipping WHOIS after an authoritative RDAP 404/not-found, matching ace3.
//!
//! `CreationDates` is ace3's `lookup_domain_creation_date`, the same lookup for a domain's
//! registration date alone, which the newly registered domains module verifies a hit with. It also
//! falls back to WHOIS when RDAP returns a response without a registration event date.
//!
//! Its results are kept in the analysis cache for 7 days, as ace3's `cache_ttl` keeps them (PLAN.md
//! decision 26): a lookup that failed is marked failed (`ResultEnvelope::error`) and isn't kept, and a
//! kept one's ages and `datetime_of_analysis` are those of the lookup it was kept from, as in ace3.

mod bootstrap;
mod parse;
mod whois;

use std::net::IpAddr;
use std::time::Duration;

use ace_results::ObservableKind;
use ace_results::ResultEnvelope;
use ace_results::types::rdap::RdapAnalysis;
use ace_sdk::cache::Cache;
use ace_sdk::http::{HttpClient, HttpErrorKind, check_status};
use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, Resources, TaskContext};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::bootstrap::{Bootstrap, BootstrapError, Kind};
pub use crate::parse::RdapDate;
pub use crate::whois::{DEFAULT_WHOIS_SERVER, validate_whois_server};
use crate::whois::{WhoisClient, WhoisQuery};

/// The module's manifest.
pub const MANIFEST: Manifest = Manifest::lookup::<RdapAnalyzer>();

/// At most this many email addresses are kept, as in ace3.
const MAX_EMAILS: usize = 20;

/// The RDAP module's settings.
#[derive(Debug, Clone, PartialEq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct RdapSettings {
    /// Where IANA's bootstrap registries (`dns.json`, `ipv4.json`, `ipv6.json`) are.
    pub bootstrap_url: String,
    /// How long a bootstrap registry is used before it is fetched again.
    pub bootstrap_ttl_seconds: u64,
    /// The timeout of each HTTP request and each WHOIS fallback lookup.
    pub request_timeout_seconds: u64,
    /// Fall back to port-43 WHOIS when RDAP cannot answer for a domain. True by default.
    pub whois_fallback: bool,
    /// Root WHOIS server queried to discover TLD WHOIS servers via `refer:`. Production requires a
    /// globally routable port-43 root referral server (`host` or `host:43`, defaulting to
    /// `whois.iana.org:43`); loopback `host:port` values are accepted for offline tests.
    pub whois_server: String,
}

impl Default for RdapSettings {
    fn default() -> Self {
        RdapSettings {
            bootstrap_url: "https://data.iana.org/rdap/".to_owned(),
            bootstrap_ttl_seconds: 24 * 3600,
            request_timeout_seconds: 30,
            whois_fallback: true,
            whois_server: DEFAULT_WHOIS_SERVER.to_owned(),
        }
    }
}

/// The RDAP module.
pub struct RdapAnalyzer {
    client: HttpClient,
    bootstrap: Bootstrap,
    whois: Option<WhoisClient>,
}

impl Module for RdapAnalyzer {
    const NAME: &'static str = "rdap_analyzer";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn, ObservableKind::Ip];
    const RESOURCES: Resources = Resources {
        timeout: Duration::from_secs(120),
        ..Resources::DEFAULT
    };
    /// ace3's `cache_ttl: 604800`, 7 days.
    const CACHE: Option<Cache> = Some(Cache::new(1, Duration::from_secs(7 * 24 * 3600)));
    type Output = RdapAnalysis;
    type Settings = RdapSettings;

    fn init(settings: &RdapSettings) -> Result<Self, ModuleError> {
        let timeout = Duration::from_secs(settings.request_timeout_seconds);
        let ttl = Duration::from_secs(settings.bootstrap_ttl_seconds);
        let client = HttpClient::builder()
            .timeout(timeout)
            .build()
            .map_err(ModuleError::other)?;
        let whois = if settings.whois_fallback {
            validate_whois_server(&settings.whois_server).map_err(ModuleError::other)?;
            Some(WhoisClient::new(&settings.whois_server, timeout, ttl))
        } else {
            None
        };
        Ok(RdapAnalyzer {
            client,
            bootstrap: Bootstrap::new(&settings.bootstrap_url, ttl),
            whois,
        })
    }
}

impl Lookup for RdapAnalyzer {
    const TCP_PORTS: &'static [u16] = &[443, whois::WHOIS_PORT];

    async fn analyze(
        &self,
        ctx: &TaskContext<RdapSettings>,
    ) -> Result<Outcome<RdapAnalysis>, ModuleError> {
        let observable = ctx.observable();
        let ip: Option<IpAddr> = observable
            .kind
            .is_subtype_of(ObservableKind::Ip)
            .then(|| observable.value.trim().parse().ok())
            .flatten();
        // a private or reserved address has no public registration data (custom_requirement)
        if let Some(ip) = ip
            && !ace_sdk::ip::is_global(ip)
        {
            return Ok(Outcome::Skipped(format!("{ip} isn't globally routable")));
        }

        let now = ctx.now();
        let mut analysis = RdapAnalysis {
            datetime_of_analysis: Some(parse::isoformat_utc(now)),
            ..RdapAnalysis::default()
        };
        // IP addresses are asked about as they are; a domain as its registrable domain
        let target = match (&ip, observable.kind.is_subtype_of(ObservableKind::Ip)) {
            (_, true) => observable.value.trim().to_owned(),
            (_, false) => ace_sdk::domains::registrable_domain(&observable.value),
        };

        let mut failure = None;
        match self.try_rdap(&target, ip, &mut analysis, now).await {
            Attempt::Done => analysis.lookup_protocol = Some("rdap".to_owned()),
            Attempt::NotFound => {}
            Attempt::Failed(rdap_error) => {
                analysis.rdap_attempt_error = Some(rdap_error.clone());
                if ip.is_none()
                    && let Some(whois) = &self.whois
                {
                    match self.try_whois(whois, &target, &mut analysis, now).await {
                        WhoisAttempt::Done => {
                            analysis.lookup_protocol = Some("whois".to_owned());
                            tracing::info!(
                                domain = %target,
                                rdap_error = %rdap_error,
                                "RDAP failed; answered via WHOIS fallback"
                            );
                        }
                        WhoisAttempt::NotFound => {
                            tracing::info!(
                                domain = %target,
                                rdap_error = %rdap_error,
                                "RDAP failed; WHOIS fallback reported domain not found"
                            );
                        }
                        WhoisAttempt::Failed(whois_error) => {
                            failure = Some(format!("rdap: {rdap_error}; whois: {whois_error}"));
                        }
                    }
                } else {
                    failure = Some(format!("rdap: {rdap_error}"));
                }
            }
            Attempt::Unavailable { message, error } => {
                if ip.is_none()
                    && let Some(whois) = &self.whois
                {
                    analysis.rdap_attempt_error = Some(message.clone());
                    match self.try_whois(whois, &target, &mut analysis, now).await {
                        WhoisAttempt::Done => {
                            analysis.lookup_protocol = Some("whois".to_owned());
                            tracing::info!(
                                domain = %target,
                                rdap_error = %message,
                                "RDAP unavailable; answered via WHOIS fallback"
                            );
                        }
                        WhoisAttempt::NotFound => {
                            tracing::info!(
                                domain = %target,
                                rdap_error = %message,
                                "RDAP unavailable; WHOIS fallback reported domain not found"
                            );
                        }
                        WhoisAttempt::Failed(whois_error) => {
                            tracing::warn!(
                                domain = %target,
                                rdap_error = %message,
                                whois_error = %whois_error,
                                "RDAP unavailable and WHOIS fallback failed; retrying task later"
                            );
                            return Err(error);
                        }
                    }
                } else {
                    return Err(error);
                }
            }
        }
        let summary = summary(&analysis, failure.as_deref());
        let mut result = ResultEnvelope::new(analysis);
        result.summary = summary;
        // the lookup failed: ace3's `Analysis.error`, which also keeps it out of ace3's cache
        result.error = failure;
        Ok(Outcome::Done(result))
    }
}

/// How an RDAP attempt went.
enum Attempt {
    Done,
    /// The registry said the domain doesn't exist; `analysis.not_found` says so.
    NotFound,
    /// RDAP couldn't answer, for this reason.
    Failed(String),
    /// RDAP server or bootstrap was transiently unreachable / unavailable.
    Unavailable {
        message: String,
        error: ModuleError,
    },
}

/// How a WHOIS fallback attempt went.
enum WhoisAttempt {
    Done,
    /// The registry said the domain doesn't exist; `analysis.not_found` says so.
    NotFound,
    /// WHOIS couldn't answer, for this reason.
    Failed(String),
}

/// The first line of an error, as ace3 records it.
fn first_line(text: &str) -> String {
    text.split('\n')
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// What RDAP said about a domain or an address.
enum Query {
    /// The response, with the registrar's merged in for a domain, and what ace3 reads of it.
    Found {
        raw: Value,
        parsed: Box<parse::Parsed>,
    },
    /// The registry said the resource doesn't exist: ace3's error for it.
    NotFound(String),
    /// RDAP couldn't answer, for this reason.
    Failed(String),
    /// The RDAP bootstrap or server was transiently unavailable.
    Unavailable { message: String, error: ModuleError },
}

/// Asks RDAP about `target`: the bootstrap's server for it, then, for a domain, the registrar's
/// related link, as whoisit's `domain` and `ip` do.
async fn query(
    client: &HttpClient,
    bootstrap: &Bootstrap,
    target: &str,
    ip: Option<IpAddr>,
) -> Query {
    let kind = match ip {
        Some(IpAddr::V4(_)) => Kind::Ipv4,
        Some(IpAddr::V6(_)) => Kind::Ipv6,
        None => Kind::Dns,
    };
    let registry = match bootstrap.registry(client, kind).await {
        Ok(registry) => registry,
        Err(BootstrapError::Http(e)) if e.is_unavailable() => {
            let message = first_line(&format!("bootstrap failed: {e}"));
            return Query::Unavailable {
                message,
                error: e.into(),
            };
        }
        Err(e) => {
            return Query::Failed(first_line(&format!("bootstrap failed: {e}")));
        }
    };

    let (urls, what, tld) = match ip {
        Some(ip) => (registry.for_ip(ip), "ip", ""),
        None => {
            let labels: Vec<&str> = target.split('.').collect();
            if labels.len() < 2 {
                return Query::Failed(format!("Failed to extract TLD from domain \"{target}\""));
            }
            // whoisit tries the last two labels before the TLD
            let sld = labels[labels.len() - 2..].join(".");
            let tld = labels[labels.len() - 1];
            (
                registry.for_tld(&sld).or_else(|| registry.for_tld(tld)),
                "domain",
                tld,
            )
        }
    };
    let Some(base) = urls.and_then(bootstrap::preferred) else {
        // whoisit's UnsupportedError, which names the last label it tried; it never refuses an
        // address, having fallback endpoints for those
        let message = if ip.is_some() {
            format!("no RDAP service for address: {target} has no known RDAP endpoint")
        } else {
            format!(
                "no RDAP service for TLD: TLD \"{tld}\" has no known RDAP endpoint and is \
                 unsupported. It may be supported by overrides, try using \
                 whoisit.bootstrap(overrides=True)"
            )
        };
        return Query::Failed(message);
    };
    let base = if base.ends_with('/') {
        base
    } else {
        format!("{base}/")
    };
    let url = format!("{base}{what}/{target}");

    let mut raw = match get(client, &url).await {
        Ok(Fetched::Json(raw)) => raw,
        Ok(Fetched::NotFound) => {
            let message = format!(
                "RDAP GET request to {url} returned a 404 error, the resource does not exist"
            );
            let error = whois::truncate_chars(
                &first_line(&format!("rdap: domain not found: {message}")),
                200,
            );
            return Query::NotFound(error);
        }
        Ok(Fetched::Error(error)) => return Query::Failed(first_line(&error)),
        Err(error) => {
            let message = first_line(&format!("rdap client error: {error}"));
            return Query::Unavailable { message, error };
        }
    };

    if ip.is_none() {
        // overlay the registrar's answer over the registry's, as whoisit's follow_related
        if let Some(related) = related_link(&raw) {
            match get(client, &related).await {
                Ok(Fetched::Json(more)) => merge(&mut raw, more),
                Ok(Fetched::NotFound) => tracing::warn!(
                    domain = %target,
                    related = %related,
                    status = "not_found",
                    "the related RDAP query failed",
                ),
                Ok(Fetched::Error(error)) => tracing::warn!(
                    domain = %target,
                    related = %related,
                    error = %error,
                    "the related RDAP query failed",
                ),
                Err(error) => tracing::warn!(
                    domain = %target,
                    related = %related,
                    error = %error,
                    "the related RDAP query failed",
                ),
            }
        }
    }

    match parse::parse(&raw, ip) {
        Ok(parsed) => Query::Found {
            raw,
            parsed: Box::new(parsed),
        },
        Err(e) => Query::Failed(first_line(&format!("rdap client error: {e}"))),
    }
}

impl RdapAnalyzer {
    async fn try_rdap(
        &self,
        target: &str,
        ip: Option<IpAddr>,
        analysis: &mut RdapAnalysis,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Attempt {
        let (raw, parsed) = match query(&self.client, &self.bootstrap, target, ip).await {
            Query::Found { raw, parsed } => (raw, *parsed),
            Query::NotFound(answer) => {
                analysis.not_found = Some(answer);
                return Attempt::NotFound;
            }
            Query::Failed(error) => return Attempt::Failed(error),
            Query::Unavailable { message, error } => {
                return Attempt::Unavailable { message, error };
            }
        };
        analysis.rdap_raw_json = Some(raw.to_string());
        analysis.domain_name = Some(if parsed.name.is_empty() {
            target.to_owned()
        } else {
            parsed.name.clone()
        });
        analysis.registrar = parsed.registrar;
        analysis.name_servers = Some(parsed.nameservers);
        let mut emails = parsed.emails;
        emails.sort();
        emails.truncate(MAX_EMAILS);
        analysis.emails = Some(emails);
        // ace3 falls back to the bootstrap's name for the registry when there is no self link
        analysis.rdap_service_url = Some(parsed.url).filter(|u| !u.is_empty());
        if ip.is_some() {
            analysis.network_cidr = parsed.network;
            analysis.network_name = Some(parsed.name).filter(|n| !n.is_empty());
            analysis.country = Some(parsed.country).filter(|c| !c.is_empty());
            analysis.ip_version = parsed.ip_version;
            analysis.assignment_type = Some(parsed.assignment_type).filter(|t| !t.is_empty());
        }
        if let Some(created) = parsed.registration {
            analysis.datetime_created = Some(created.isoformat());
            analysis.age_created_in_days = Some(created.age_in_days(now));
        }
        if let Some(updated) = parsed.last_changed {
            analysis.datetime_of_last_update = Some(updated.isoformat());
            analysis.age_last_updated_in_days = Some(updated.age_in_days(now));
        }
        if let Some(expires) = parsed.expiration {
            analysis.datetime_expiration = Some(expires.isoformat());
        }
        Attempt::Done
    }

    async fn try_whois(
        &self,
        whois: &WhoisClient,
        target: &str,
        analysis: &mut RdapAnalysis,
        now: chrono::DateTime<chrono::Utc>,
    ) -> WhoisAttempt {
        let parsed = match whois.query(target).await {
            WhoisQuery::Found(parsed) => *parsed,
            WhoisQuery::NotFound(line) => {
                let answer = whois::truncate_chars(
                    &first_line(&format!("whois: domain not found: {line}")),
                    200,
                );
                analysis.not_found = Some(answer);
                return WhoisAttempt::NotFound;
            }
            WhoisQuery::Failed(error) => return WhoisAttempt::Failed(first_line(&error)),
        };
        analysis.domain_name = parsed.domain_name;
        analysis.registrar = parsed.registrar;
        analysis.name_servers = Some(parsed.name_servers);
        let mut emails = parsed.emails;
        emails.sort();
        emails.truncate(MAX_EMAILS);
        analysis.emails = Some(emails);
        if let Some(created) = parsed.creation_date {
            analysis.datetime_created = Some(created.isoformat());
            analysis.age_created_in_days = Some(created.age_in_days(now));
        }
        if let Some(updated) = parsed.updated_date {
            analysis.datetime_of_last_update = Some(updated.isoformat());
            analysis.age_last_updated_in_days = Some(updated.age_in_days(now));
        }
        if let Some(expires) = parsed.expiration_date {
            analysis.datetime_expiration = Some(expires.isoformat());
        }
        WhoisAttempt::Done
    }
}

/// A GET that answers with JSON. A peer that can't be reached fails the task, so it runs again
/// later.
async fn get(client: &HttpClient, url: &str) -> Result<Fetched, ModuleError> {
    let request = client
        .get(url)
        .header("Accept", "application/rdap+json, application/json");
    let response = match client.send(request).await {
        Ok(response) => response,
        Err(e) if e.is_unavailable() => return Err(e.into()),
        Err(e) => return Ok(Fetched::Error(format!("rdap client error: {e}"))),
    };
    let status = response.status();
    let response = match check_status(response) {
        Ok(response) => response,
        Err(e) if e.is_unavailable() => return Err(e.into()),
        Err(e) if e.kind() == HttpErrorKind::Status(reqwest::StatusCode::NOT_FOUND) => {
            return Ok(Fetched::NotFound);
        }
        Err(_) => {
            // whoisit's messages for the statuses it names
            let what = match status.as_u16() {
                401 => "a 401 error, unauthorized".to_owned(),
                403 => "a 403 error, forbidden".to_owned(),
                422 => "a 422 error, the request was unprocessable".to_owned(),
                500 => "a 500 error, the resource returned a remote server error".to_owned(),
                code => format!("a non-200 status code of {code}"),
            };
            return Ok(Fetched::Error(format!(
                "RDAP GET request to {url} returned {what}"
            )));
        }
    };
    match response.json::<Value>().await {
        Ok(raw) => Ok(Fetched::Json(raw)),
        Err(e) => Ok(Fetched::Error(format!(
            "Failed to parse RDAP Query response as JSON: {e}"
        ))),
    }
}

enum Fetched {
    Json(Value),
    NotFound,
    Error(String),
}

/// The first `related` or `registration` link that isn't a web page.
fn related_link(raw: &Value) -> Option<String> {
    raw["links"].as_array()?.iter().find_map(|link| {
        let rel = link["rel"].as_str().unwrap_or_default();
        let href = link["href"].as_str().unwrap_or_default();
        let kind = link["type"].as_str().unwrap_or_default();
        (matches!(rel, "related" | "registration")
            && !href.is_empty()
            && !kind.starts_with("text/html"))
        .then(|| href.to_owned())
    })
}

/// whoisit's `recursive_merge`: objects merge key by key, `events` lists merge by
/// `eventAction` and `notices` and `remarks` by `title`, and anything else is replaced.
fn merge(into: &mut Value, from: Value) {
    let (Value::Object(into), Value::Object(from)) = (into, from) else {
        return;
    };
    for (key, value) in from {
        match (into.get_mut(&key), value) {
            (Some(existing @ Value::Object(_)), value @ Value::Object(_)) => merge(existing, value),
            (existing, Value::Array(list)) if key == "events" => {
                let base = existing
                    .and_then(|e| e.as_array().cloned())
                    .unwrap_or_default();
                into.insert(key, Value::Array(merge_lists(base, list, "eventAction")));
            }
            (existing, Value::Array(list)) if key == "notices" || key == "remarks" => {
                let base = existing
                    .and_then(|e| e.as_array().cloned())
                    .unwrap_or_default();
                into.insert(key, Value::Array(merge_lists(base, list, "title")));
            }
            (_, value) => {
                into.insert(key, value);
            }
        }
    }
}

/// whoisit's `recursive_merge_lists`: entries without the key are dropped.
fn merge_lists(base: Vec<Value>, more: Vec<Value>, key: &str) -> Vec<Value> {
    let keyed = |list: Vec<Value>| -> Vec<(String, Value)> {
        let mut out: Vec<(String, Value)> = Vec::new();
        for item in list {
            let Some(name) = item.get(key).map(|k| k.to_string()) else {
                continue;
            };
            match out.iter_mut().find(|(n, _)| *n == name) {
                Some(slot) => slot.1 = item,
                None => out.push((name, item)),
            }
        }
        out
    };
    let mut merged = keyed(base);
    for (name, item) in keyed(more) {
        match merged.iter_mut().find(|(n, _)| *n == name) {
            Some((_, existing)) if existing.is_object() && item.is_object() => {
                merge(existing, item)
            }
            Some(slot) => slot.1 = item,
            None => merged.push((name, item)),
        }
    }
    merged.into_iter().map(|(_, item)| item).collect()
}

/// `format_item_list_for_summary`.
fn item_list(items: &[String]) -> String {
    let mut text = items
        .iter()
        .take(20)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > 20 {
        text.push_str(&format!(" + {} more", items.len() - 20));
    }
    text
}

/// `RdapAnalysis.generate_summary`, with the result's error, which ace3 reads from the analysis.
fn summary(analysis: &RdapAnalysis, error: Option<&str>) -> Option<String> {
    let mut parts = Vec::new();
    let suffix = if analysis.lookup_protocol.as_deref() == Some("whois") {
        " (whois fallback)"
    } else {
        ""
    };
    if let Some(error) = error {
        parts.push(format!("error: {error}"));
    } else if let Some(not_found) = &analysis.not_found {
        parts.push(not_found.clone());
    } else {
        if let Some(cidr) = &analysis.network_cidr {
            match &analysis.network_name {
                Some(name) => parts.push(format!("network: {cidr} ({name})")),
                None => parts.push(format!("network: {cidr}")),
            }
        }
        if let Some(country) = &analysis.country {
            parts.push(format!("country: {country}"));
        }
        if let Some(age) = &analysis.age_created_in_days {
            parts.push(format!("created: {age} day(s) ago"));
        }
        if let Some(age) = &analysis.age_last_updated_in_days {
            parts.push(format!("last updated: {age} day(s) ago"));
        }
        if let Some(servers) = analysis.name_servers.as_ref().filter(|s| !s.is_empty()) {
            parts.push(format!("nameservers: ({})", item_list(servers)));
        }
        if let Some(registrar) = &analysis.registrar {
            parts.push(format!("registrar: {registrar}"));
        }
        if let Some(url) = &analysis.rdap_service_url {
            parts.push(format!("rdap service: {url}"));
        }
        if let Some(emails) = analysis.emails.as_ref().filter(|e| !e.is_empty()) {
            parts.push(format!("emails: ({})", item_list(emails)));
        }
    }
    (!parts.is_empty()).then(|| format!("RDAP Analysis{suffix}: {}", parts.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn related_answers_overlay_the_registry_answer() {
        let mut raw = json!({
            "ldhName": "EXAMPLE.COM",
            "events": [{"eventAction": "registration", "eventDate": "1995"}, {"no": "action"}],
            "secureDNS": {"delegationSigned": false},
        });
        merge(
            &mut raw,
            json!({
                "events": [{"eventAction": "registration", "eventDate": "1996"},
                           {"eventAction": "expiration", "eventDate": "2030"}],
                "secureDNS": {"zoneSigned": true},
                "port43": "whois.example",
            }),
        );
        assert_eq!(
            raw,
            json!({
                "ldhName": "EXAMPLE.COM",
                "events": [{"eventAction": "registration", "eventDate": "1996"},
                           {"eventAction": "expiration", "eventDate": "2030"}],
                "secureDNS": {"delegationSigned": false, "zoneSigned": true},
                "port43": "whois.example",
            })
        );
    }
}

/// What `CreationDates::lookup` found, ace3's `DomainCreationLookup`: the registration date and
/// the protocol that gave it, or why there's none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationLookup {
    pub created: Option<RdapDate>,
    /// `"rdap"` or `"whois"` when there's a date.
    pub protocol: Option<&'static str>,
    pub error: Option<String>,
}

/// How many successful lookups `CreationDates` remembers, ace3's `_CREATION_DATE_MEMO_MAX`.
pub const CREATION_MEMO_MAX: usize = 4096;

/// ace3's `lookup_domain_creation_date`: a registrable domain's registration date from RDAP with
/// port-43 WHOIS fallback when RDAP cannot answer or omits the registration date. Successes are
/// remembered for the process, at most `CREATION_MEMO_MAX`, the oldest dropped first. A failure
/// isn't remembered, so it's tried again next time.
pub struct CreationDates {
    client: HttpClient,
    bootstrap: Bootstrap,
    bootstrap_ttl: Duration,
    whois: Option<WhoisClient>,
    memo: std::sync::Mutex<(
        std::collections::HashMap<String, CreationLookup>,
        std::collections::VecDeque<String>,
    )>,
}

impl CreationDates {
    pub fn new(client: HttpClient, bootstrap_url: &str, bootstrap_ttl: Duration) -> Self {
        CreationDates {
            client,
            bootstrap: Bootstrap::new(bootstrap_url, bootstrap_ttl),
            bootstrap_ttl,
            whois: Some(WhoisClient::new(
                DEFAULT_WHOIS_SERVER,
                Duration::from_secs(RdapSettings::default().request_timeout_seconds),
                bootstrap_ttl,
            )),
            memo: std::sync::Mutex::default(),
        }
    }

    /// Configures the root WHOIS server and timeout used for WHOIS fallback.
    pub fn with_whois(mut self, server: &str, timeout: Duration) -> Self {
        self.whois = Some(WhoisClient::new(server, timeout, self.bootstrap_ttl));
        self
    }

    /// Disables port-43 WHOIS fallback.
    pub fn without_whois(mut self) -> Self {
        self.whois = None;
        self
    }

    /// The registration date of `domain`, a normalized registrable domain. When RDAP is transiently
    /// unavailable and WHOIS cannot answer either, fails with `ModuleError::Unavailable`, as the
    /// RDAP module's lookup does.
    pub async fn lookup(&self, domain: &str) -> Result<CreationLookup, ModuleError> {
        if let Some(found) = self
            .memo
            .lock()
            .ok()
            .and_then(|memo| memo.0.get(domain).cloned())
        {
            return Ok(found);
        }
        let (rdap_error, unavailable) =
            match query(&self.client, &self.bootstrap, domain, None).await {
                Query::Found { parsed, .. } => match parsed.registration {
                    Some(created) => {
                        let found = CreationLookup {
                            created: Some(created),
                            protocol: Some("rdap"),
                            error: None,
                        };
                        self.remember(domain, &found);
                        return Ok(found);
                    }
                    // the registry left the registration event out; ace3 asks WHOIS next
                    None => ("rdap result has no registration date".to_owned(), None),
                },
                // an authoritative not found is the answer, with no WHOIS after it
                Query::NotFound(error) => {
                    return Ok(CreationLookup {
                        created: None,
                        protocol: None,
                        error: Some(error),
                    });
                }
                Query::Failed(error) => (error, None),
                Query::Unavailable { message, error } => (message, Some(error)),
            };

        if let Some(whois) = &self.whois {
            let whois_error = match whois.query(domain).await {
                WhoisQuery::Found(parsed) => match parsed.creation_date {
                    Some(created) => {
                        let found = CreationLookup {
                            created: Some(created),
                            protocol: Some("whois"),
                            error: None,
                        };
                        self.remember(domain, &found);
                        tracing::info!(
                            domain,
                            rdap_error = %rdap_error,
                            "verified domain creation date via WHOIS fallback"
                        );
                        return Ok(found);
                    }
                    None => "no creation date in result".to_owned(),
                },
                WhoisQuery::NotFound(line) => whois::truncate_chars(&first_line(&line), 200),
                WhoisQuery::Failed(error) => first_line(&error),
            };
            if let Some(unavail) = unavailable {
                tracing::warn!(
                    domain,
                    rdap_error = %rdap_error,
                    whois_error = %whois_error,
                    "RDAP unavailable and WHOIS fallback failed; retrying task later"
                );
                return Err(unavail);
            }
            return Ok(CreationLookup {
                created: None,
                protocol: None,
                error: Some(format!("rdap: {rdap_error}; whois: {whois_error}")),
            });
        }

        if let Some(unavail) = unavailable {
            return Err(unavail);
        }
        Ok(CreationLookup {
            created: None,
            protocol: None,
            error: Some(format!("rdap: {rdap_error}")),
        })
    }

    fn remember(&self, domain: &str, found: &CreationLookup) {
        let Ok(mut memo) = self.memo.lock() else {
            return;
        };
        let (map, order) = &mut *memo;
        if map.len() >= CREATION_MEMO_MAX
            && let Some(oldest) = order.pop_front()
        {
            map.remove(&oldest);
        }
        if map.insert(domain.to_owned(), found.clone()).is_none() {
            order.push_back(domain.to_owned());
        }
    }
}
