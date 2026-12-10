//! Port-43 WHOIS fallback client and parser (RFC 3912).
//!
//! Used by `RdapAnalyzer` and `CreationDates` when RDAP cannot answer for a domain (for example a
//! TLD with no IANA RDAP endpoint such as `.edu` or `.de`, an RDAP error, or an RDAP response that
//! omits a registration event date for `CreationDates`).
//!
//! Every network step (DNS resolution, TCP connect, write, and read) is bounded by
//! `tokio::time::timeout` against a single per-lookup deadline, and every response is capped at
//! `MAX_RESPONSE_BYTES`. In production, referral hosts must be valid DNS hostnames, always connect
//! on TCP port 43, and resolve to globally routable addresses (`ace_sdk::ip::is_global`). When the
//! configured root server is on loopback (for offline tests), only loopback referrals are followed
//! so tests never reach the internet.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, TimeZone};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};

use crate::MAX_EMAILS;
use crate::parse::RdapDate;

/// The default root WHOIS server used to discover TLD WHOIS servers via `refer:`.
pub const DEFAULT_WHOIS_SERVER: &str = "whois.iana.org:43";

/// Standard port-43 WHOIS TCP port (RFC 3912).
pub const WHOIS_PORT: u16 = 43;

/// Hard cap on a single WHOIS response so a broken or hostile server cannot exhaust pool memory.
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum referral hops after the TLD WHOIS server (e.g. thin registry -> registrar).
const MAX_REFERRALS: usize = 2;

/// Maximum number of TLD -> WHOIS server entries cached in memory per client.
const MAX_TLD_CACHE: usize = 1024;

/// Hard cap on parsed nameservers kept per WHOIS lookup.
const MAX_NAME_SERVERS: usize = 100;

/// Maximum time to cache an authoritative "no WHOIS server" negative TLD referral.
const NEGATIVE_TLD_CACHE_TTL: Duration = Duration::from_secs(300);

/// Upper bound on DNS resolution and TCP connect per hop, even when the overall timeout is longer.
const CONNECT_TIMEOUT_CAP: Duration = Duration::from_secs(10);

/// Parsed domain registration fields from a WHOIS text response.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WhoisParsed {
    pub domain_name: Option<String>,
    pub registrar: Option<String>,
    pub name_servers: Vec<String>,
    pub emails: Vec<String>,
    pub creation_date: Option<RdapDate>,
    pub updated_date: Option<RdapDate>,
    pub expiration_date: Option<RdapDate>,
}

impl WhoisParsed {
    fn has_structured_fields(&self) -> bool {
        self.has_registration_record() || self.domain_name.is_some() || self.updated_date.is_some()
    }

    fn has_registration_record(&self) -> bool {
        self.creation_date.is_some()
            || self.registrar.is_some()
            || !self.name_servers.is_empty()
            || self.expiration_date.is_some()
    }

    /// Fills any missing fields from a registrar referral response and unions nameservers and
    /// emails. Registry values take precedence for scalar fields.
    fn merge_from(&mut self, other: WhoisParsed) {
        if self.domain_name.is_none() {
            self.domain_name = other.domain_name;
        }
        if self.registrar.is_none() {
            self.registrar = other.registrar;
        }
        if self.creation_date.is_none() {
            self.creation_date = other.creation_date;
        }
        if self.updated_date.is_none() {
            self.updated_date = other.updated_date;
        }
        if self.expiration_date.is_none() {
            self.expiration_date = other.expiration_date;
        }
        if self.name_servers.len() < MAX_NAME_SERVERS {
            let mut seen_ns: HashSet<String> = self
                .name_servers
                .iter()
                .map(|ns| ns.to_ascii_lowercase())
                .collect();
            for ns in other.name_servers {
                if self.name_servers.len() >= MAX_NAME_SERVERS {
                    break;
                }
                if seen_ns.insert(ns.to_ascii_lowercase()) {
                    self.name_servers.push(ns);
                }
            }
        }
        let mut emails: BTreeSet<String> = self.emails.drain(..).collect();
        emails.extend(other.emails);
        self.emails = emails.into_iter().take(MAX_EMAILS).collect();
    }
}

/// Outcome of a port-43 WHOIS lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhoisQuery {
    /// Registry (and optional registrar referral) answered with parsed domain metadata.
    Found(Box<WhoisParsed>),
    /// Authoritative "domain does not exist" from the registry: the first relevant line of the
    /// reply (without the `whois: domain not found:` prefix).
    NotFound(String),
    /// WHOIS could not answer, with a single-line reason.
    Failed(String),
}

/// Bounded async port-43 WHOIS client with an in-memory TLD referral cache.
pub struct WhoisClient {
    root_server: String,
    timeout: Duration,
    tld_ttl: Duration,
    negative_tld_ttl: Duration,
    loopback_mode: bool,
    tld_cache: Mutex<HashMap<String, (Instant, Option<String>)>>,
}

impl WhoisClient {
    pub fn new(root_server: &str, timeout: Duration, tld_ttl: Duration) -> Self {
        let root_server = root_server.trim().to_owned();
        let loopback_mode = parse_host_port(&root_server)
            .map(|(host, _)| is_loopback_host(&host))
            .unwrap_or(false);
        WhoisClient {
            root_server,
            timeout,
            tld_ttl,
            negative_tld_ttl: tld_ttl.min(NEGATIVE_TLD_CACHE_TTL),
            loopback_mode,
            tld_cache: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    fn with_negative_tld_ttl(mut self, ttl: Duration) -> Self {
        self.negative_tld_ttl = self.tld_ttl.min(ttl);
        self
    }

    /// Looks up registration data for `domain` (a normalized registrable domain).
    pub async fn query(&self, domain: &str) -> WhoisQuery {
        let domain = domain.trim().trim_end_matches('.');
        if domain.is_empty()
            || domain
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_whitespace())
        {
            return WhoisQuery::Failed(format!("invalid domain for WHOIS query: \"{domain}\""));
        }
        let Some((_, tld)) = domain.rsplit_once('.') else {
            return WhoisQuery::Failed(format!("Failed to extract TLD from domain \"{domain}\""));
        };
        let tld = tld.to_ascii_lowercase();
        let deadline = tokio::time::Instant::now() + self.timeout;

        let tld_server = match self.resolve_tld_server(&tld, deadline).await {
            Ok(Some(server)) => server,
            Ok(None) => {
                return WhoisQuery::Failed(format!("no WHOIS server for TLD \"{tld}\""));
            }
            Err(err) => return WhoisQuery::Failed(err),
        };

        let mut visited = HashSet::new();
        visited.insert(tld_server.to_ascii_lowercase());

        let wire_query = format_registry_query(&tld_server, domain);
        tracing::debug!(domain, server = %tld_server, "querying TLD WHOIS server");
        let raw = match self.exchange(&tld_server, &wire_query, deadline).await {
            Ok(text) => text,
            Err(err) => return WhoisQuery::Failed(err),
        };

        let mut parsed = parse_whois_text(&raw);
        if !parsed.has_registration_record()
            && let Some(line) = detect_not_found(&raw)
        {
            return WhoisQuery::NotFound(line);
        }

        // Follow thin-registry referrals (for example Verisign -> registrar WHOIS) up to
        // MAX_REFERRALS hops. A referral failure keeps the registry's answer.
        let mut current_raw = raw;
        for _ in 0..MAX_REFERRALS {
            let Some(referral) = extract_referral(&current_raw, false) else {
                break;
            };
            let Some(target) = self.validate_referral(&referral) else {
                tracing::debug!(
                    domain,
                    referral = %referral,
                    loopback_mode = self.loopback_mode,
                    "skipping WHOIS referral target"
                );
                break;
            };
            let key = target.to_ascii_lowercase();
            if !visited.insert(key) {
                break;
            }
            let referral_query = format_registry_query(&target, domain);
            tracing::debug!(domain, referral = %target, "following WHOIS referral");
            match self.exchange(&target, &referral_query, deadline).await {
                Ok(more_raw) => {
                    let more_parsed = parse_whois_text(&more_raw);
                    if !more_parsed.has_registration_record()
                        && detect_not_found(&more_raw).is_some()
                    {
                        if !parsed.has_structured_fields()
                            && let Some(line) = detect_not_found(&more_raw)
                        {
                            return WhoisQuery::NotFound(line);
                        }
                        break;
                    }
                    parsed.merge_from(more_parsed);
                    current_raw = more_raw;
                }
                Err(err) => {
                    tracing::warn!(
                        domain,
                        referral = %target,
                        error = %err,
                        "WHOIS referral query failed; keeping registry response"
                    );
                    break;
                }
            }
        }

        if !parsed.has_structured_fields() {
            let reason = first_meaningful_line(&current_raw)
                .unwrap_or_else(|| "empty WHOIS response".to_owned());
            return WhoisQuery::Failed(truncate_chars(&reason, 200));
        }

        WhoisQuery::Found(Box::new(parsed))
    }

    fn tld_cache_ttl(&self, server: &Option<String>) -> Duration {
        if server.is_some() {
            self.tld_ttl
        } else {
            self.negative_tld_ttl
        }
    }

    fn is_tld_cache_fresh(&self, fetched: Instant, server: &Option<String>) -> bool {
        fetched.elapsed() < self.tld_cache_ttl(server)
    }

    fn store_tld_cache(&self, tld: &str, referred: Option<String>) {
        let Ok(mut cache) = self.tld_cache.lock() else {
            return;
        };
        cache.retain(|_, (fetched, server)| self.is_tld_cache_fresh(*fetched, server));
        if referred.is_none() && matches!(cache.get(tld), Some((_, Some(_)))) {
            return;
        }
        if !cache.contains_key(tld)
            && cache.len() >= MAX_TLD_CACHE
            && let Some(oldest_key) = cache
                .iter()
                .min_by_key(|(_, (fetched, _))| *fetched)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest_key);
        }
        cache.insert(tld.to_owned(), (Instant::now(), referred));
    }

    async fn resolve_tld_server(
        &self,
        tld: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Option<String>, String> {
        if let Ok(mut cache) = self.tld_cache.lock() {
            cache.retain(|_, (fetched, server)| self.is_tld_cache_fresh(*fetched, server));
            if let Some((_, server)) = cache.get(tld) {
                tracing::debug!(tld, server = ?server, "using cached WHOIS TLD referral");
                return Ok(server.clone());
            }
        }

        tracing::debug!(tld, server = %self.root_server, "querying root WHOIS server for TLD");
        let response = self
            .exchange(&self.root_server, &format!("{tld}\r\n"), deadline)
            .await?;

        let referred = if let Some(raw) = extract_referral(&response, true) {
            let validated = self.validate_referral(&raw);
            if validated.is_none() {
                tracing::warn!(
                    tld,
                    server = %self.root_server,
                    referral = %raw,
                    loopback_mode = self.loopback_mode,
                    "rejected root WHOIS TLD referral target"
                );
            }
            validated
        } else if is_authoritative_root_no_referral(&response) {
            None
        } else {
            let reason = first_meaningful_line(&response)
                .or_else(|| {
                    response
                        .lines()
                        .map(str::trim)
                        .find(|line| !line.is_empty())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "empty root WHOIS response".to_owned());
            return Err(format!(
                "root WHOIS server returned unexpected reply: {}",
                truncate_chars(&reason, 200)
            ));
        };

        self.store_tld_cache(tld, referred.clone());

        Ok(referred)
    }

    /// Validates a referral target from a WHOIS response.
    ///
    /// In production mode, referrals must be valid DNS hostnames (no port, no IP literal) and
    /// always connect on port 43. In loopback test mode, only loopback `SocketAddr` targets are
    /// accepted so offline tests never leak out to the internet.
    fn validate_referral(&self, raw: &str) -> Option<String> {
        let target = raw.trim().trim_end_matches('.');
        if target.is_empty() || target.len() > 253 {
            return None;
        }
        if self.loopback_mode {
            let addr: SocketAddr = target.parse().ok()?;
            return addr.ip().is_loopback().then(|| addr.to_string());
        }
        if !is_valid_referral_hostname(target) {
            return None;
        }
        Some(format!("{target}:{WHOIS_PORT}"))
    }

    /// Sends one WHOIS query over TCP and reads up to `MAX_RESPONSE_BYTES`, with every network
    /// wait bounded by `tokio::time::timeout` against `deadline`.
    async fn exchange(
        &self,
        server: &str,
        query: &str,
        deadline: tokio::time::Instant,
    ) -> Result<String, String> {
        let (host, port) = parse_host_port(server)
            .ok_or_else(|| format!("invalid WHOIS server address: \"{server}\""))?;
        if !self.loopback_mode && port != WHOIS_PORT {
            return Err(format!(
                "WHOIS server \"{server}\" uses disallowed port {port}"
            ));
        }

        let remaining = || {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                Err(format!("whois client error: timed out querying {server}"))
            } else {
                Ok(rem)
            }
        };

        let resolve_timeout = remaining()?.min(CONNECT_TIMEOUT_CAP);
        let addrs: Vec<SocketAddr> =
            tokio::time::timeout(resolve_timeout, lookup_host((host.as_str(), port)))
                .await
                .map_err(|_| format!("whois client error: timed out resolving {host}"))?
                .map_err(|e| format!("whois client error: failed to resolve {host}: {e}"))?
                .filter(|addr| {
                    if self.loopback_mode {
                        addr.ip().is_loopback()
                    } else {
                        ace_sdk::ip::is_global(addr.ip())
                    }
                })
                .collect();

        if addrs.is_empty() {
            return Err(format!(
                "whois client error: no allowed address resolved for {server}"
            ));
        }

        let mut last_err = None;
        let mut stream = None;
        for addr in addrs {
            let connect_timeout = remaining()?.min(CONNECT_TIMEOUT_CAP);
            match tokio::time::timeout(connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    stream = Some(s);
                    break;
                }
                Ok(Err(e)) => {
                    last_err = Some(format!("connect to {server} failed: {e}"));
                }
                Err(_) => {
                    last_err = Some(format!("timed out connecting to {server}"));
                }
            }
        }
        let mut stream = stream.ok_or_else(|| {
            format!(
                "whois client error: {}",
                last_err.unwrap_or_else(|| format!("could not connect to {server}"))
            )
        })?;

        let write_timeout = remaining()?;
        tokio::time::timeout(write_timeout, async {
            stream.write_all(query.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| format!("whois client error: timed out writing to {server}"))?
        .map_err(|e| format!("whois client error: write to {server} failed: {e}"))?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if buf.len() >= MAX_RESPONSE_BYTES {
                tracing::warn!(
                    server,
                    cap = MAX_RESPONSE_BYTES,
                    "WHOIS response reached size cap; truncating"
                );
                break;
            }
            let read_timeout = remaining()?;
            let n = tokio::time::timeout(read_timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| format!("whois client error: timed out reading from {server}"))?
                .map_err(|e| format!("whois client error: read from {server} failed: {e}"))?;
            if n == 0 {
                break;
            }
            let keep = (MAX_RESPONSE_BYTES - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..keep]);
        }

        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

/// Formats the wire query for registries that require special flags.
fn format_registry_query(server: &str, domain: &str) -> String {
    let host = parse_host_port(server)
        .map(|(h, _)| h.to_ascii_lowercase())
        .unwrap_or_default();
    match host.as_str() {
        "whois.verisign-grs.com" => format!("domain {domain}\r\n"),
        "whois.jprs.jp" => format!("{domain}/e\r\n"),
        "whois.denic.de" => format!("-T dn,ace {domain}\r\n"),
        _ => format!("{domain}\r\n"),
    }
}

/// Validates a configured `whois_server` setting at module init.
///
/// Production requires a globally routable port-43 root referral server (`host` or `host:43`).
/// Loopback `host:port` values are accepted for offline tests.
pub fn validate_whois_server(server: &str) -> Result<(), String> {
    let (host, port) =
        parse_host_port(server).ok_or_else(|| format!("invalid whois_server \"{server}\""))?;
    if port == 0 {
        return Err(format!(
            "invalid whois_server \"{server}\": port must be non-zero"
        ));
    }
    if is_loopback_host(&host) {
        return Ok(());
    }
    if port != WHOIS_PORT {
        return Err(format!(
            "invalid whois_server \"{server}\": production WHOIS requires port {WHOIS_PORT}"
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !ace_sdk::ip::is_global(ip) {
            return Err(format!(
                "invalid whois_server \"{server}\": IP address {ip} is not globally routable"
            ));
        }
        return Ok(());
    }
    let trimmed_host = host.trim_end_matches('.');
    if !is_valid_referral_hostname(trimmed_host) {
        return Err(format!(
            "invalid whois_server \"{server}\": host \"{host}\" is not a valid DNS hostname"
        ));
    }
    Ok(())
}

/// Parses `host` or `host:port` (including bracketed IPv6 `[::1]:4343`), defaulting to port 43.
fn parse_host_port(server: &str) -> Option<(String, u16)> {
    let server = server.trim();
    if server.is_empty() {
        return None;
    }
    if let Some(rest) = server.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => WHOIS_PORT,
            None => return None,
        };
        return Some((host.to_owned(), port));
    }
    if let Some((host, port_str)) = server.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse().ok()?;
        return Some((host.to_owned(), port));
    }
    Some((server.to_owned(), WHOIS_PORT))
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// True if `host` is a plain DNS hostname (no port, no IP address, valid LDH labels).
fn is_valid_referral_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// True when a root WHOIS reply without a `refer:` line is an authoritative IANA negative answer
/// (either `returned 0 objects` or a `domain:` record without `refer:`), rather than an empty EOF
/// or a rate-limit/error banner.
fn is_authoritative_root_no_referral(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.to_ascii_lowercase().contains("returned 0 objects") {
            return true;
        }
        if trimmed.starts_with('%') || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = trimmed.split_once(':')
            && normalize_key(key) == "domain"
            && !value.trim().is_empty()
        {
            return true;
        }
    }
    false
}

/// Extracts a referral WHOIS server from a response.
///
/// When `is_root` is true (IANA root response), looks for `refer:` or `whois:`.
/// For registry responses, looks for `Registrar WHOIS Server:`, `Whois Server:`, `refer:`, or
/// `whois:`.
pub(crate) fn extract_referral(text: &str, is_root: bool) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('%') || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with(">>>") {
            break;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            continue;
        };
        let key = normalize_key(key);
        let matched = if is_root {
            matches!(key.as_str(), "refer" | "whois")
        } else {
            matches!(
                key.as_str(),
                "registrar whois server" | "whois server" | "refer" | "whois"
            )
        };
        if !matched {
            continue;
        }
        let value = value.trim();
        let value = value
            .strip_prefix("whois://")
            .or_else(|| value.strip_prefix("WHOIS://"))
            .unwrap_or(value);
        if value.is_empty()
            || value.eq_ignore_ascii_case("none")
            || value.contains("://")
            || value.contains('/')
        {
            continue;
        }
        // Take the first whitespace token in case a server appends comments.
        if let Some(token) = value.split_whitespace().next()
            && !token.is_empty()
        {
            return Some(token.to_owned());
        }
    }
    None
}

/// Detects an authoritative "domain does not exist" reply when the response carries no
/// registration record.
pub(crate) fn detect_not_found(text: &str) -> Option<String> {
    let mut matched_line: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let stripped = lower.trim_start_matches(['%', '#', ' ']);
        let is_not_found = stripped.starts_with("no match for")
            || stripped.starts_with("no match:")
            || stripped.starts_with("no match!!")
            || stripped == "no match"
            || stripped == "not found"
            || stripped.starts_with("not found:")
            || stripped.starts_with("domain not found")
            || stripped.contains("object does not exist")
            || stripped.starts_with("no entries found")
            || stripped.starts_with("no data found")
            || stripped.starts_with("no such domain")
            || stripped.starts_with("nothing found")
            || stripped.starts_with("no information available about domain name")
            || stripped == "status: free"
            || stripped == "status: available"
            || stripped == "status: not registered"
            || stripped == "domain status: available"
            || stripped == "domain status: free"
            || stripped == "domain status: no object found"
            || stripped.contains("is available for registration")
            || (stripped.starts_with("domain ") && stripped.ends_with(" is free"))
            || stripped == "not registered";
        if is_not_found {
            matched_line = Some(trimmed.to_owned());
            break;
        }
    }
    let matched = matched_line?;
    // Match python-whois: use the first non-empty non-comment line when present (for example
    // DENIC's `Domain: unregistered-xyz.de`), falling back to the matching line itself.
    let first = first_meaningful_line(text).unwrap_or(matched);
    Some(truncate_chars(&first, 200))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    DomainName,
    Registrar,
    NameServers,
}

/// Parses domain metadata from a WHOIS response text.
pub(crate) fn parse_whois_text(text: &str) -> WhoisParsed {
    let mut parsed = WhoisParsed::default();
    let mut section: Option<Section> = None;
    let mut emails = BTreeSet::new();
    let mut seen_ns = HashSet::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with(">>>") {
            break;
        }
        if trimmed.is_empty() {
            section = None;
            continue;
        }
        if trimmed.starts_with('%') || trimmed.starts_with('#') {
            continue;
        }

        // Collect emails from non-comment lines before the footer.
        extract_emails_from_line(trimmed, &mut emails);

        let indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');

        // JPRS `.jp` uses `[Key] value` lines.
        if let Some((key, value)) = split_whois_field(trimmed) {
            let norm = normalize_key(key);
            if apply_field(&norm, value.trim(), &mut parsed, &mut seen_ns, &mut section) {
                continue;
            }
            // A non-indented header with no inline value (such as `Registrant:`) ends any
            // previous multi-line block so its lines do not bleed into `Name Servers:`.
            if !indented && value.trim().is_empty() {
                section = None;
                continue;
            }
        }

        if indented {
            match section {
                Some(Section::NameServers) => {
                    if let Some(ns) = parse_nameserver_token(trimmed) {
                        push_unique_ci(&mut parsed.name_servers, &mut seen_ns, ns);
                    }
                }
                Some(Section::DomainName) => {
                    if parsed.domain_name.is_none() && looks_like_hostname(trimmed) {
                        parsed.domain_name = Some(trimmed.to_owned());
                    }
                    section = None;
                }
                Some(Section::Registrar) => {
                    if parsed.registrar.is_none() {
                        parsed.registrar = Some(trimmed.to_owned());
                    }
                    section = None;
                }
                None => {}
            }
        } else {
            section = None;
        }
    }

    parsed.emails = emails.into_iter().take(MAX_EMAILS).collect();
    parsed
}

fn split_whois_field(trimmed: &str) -> Option<(&str, &str)> {
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((key, value)) = rest.split_once(']')
    {
        return Some((key, value));
    }
    let (key, value) = trimmed.split_once(':')?;
    // Ignore lines where the text before `:` is too long or looks like a URL (`http://`).
    if key.len() > 64 || value.starts_with("//") {
        return None;
    }
    Some((key, value))
}

fn apply_field(
    key: &str,
    value: &str,
    parsed: &mut WhoisParsed,
    seen_ns: &mut HashSet<String>,
    section: &mut Option<Section>,
) -> bool {
    match key {
        "domain name" | "domain" => {
            if value.is_empty() {
                *section = Some(Section::DomainName);
            } else {
                if parsed.domain_name.is_none() {
                    parsed.domain_name = Some(value.to_owned());
                }
                *section = None;
            }
            true
        }
        "registrar" | "sponsoring registrar" | "registrar name" | "registrar organization" => {
            if value.is_empty() {
                *section = Some(Section::Registrar);
            } else {
                if parsed.registrar.is_none() {
                    parsed.registrar = Some(value.to_owned());
                }
                *section = None;
            }
            true
        }
        "name server" | "nserver" | "nameserver" | "ns" | "dns" => {
            if value.is_empty() {
                *section = Some(Section::NameServers);
            } else {
                if let Some(ns) = parse_nameserver_token(value) {
                    push_unique_ci(&mut parsed.name_servers, seen_ns, ns);
                }
                *section = None;
            }
            true
        }
        "name servers" | "nameservers" => {
            if value.is_empty() {
                *section = Some(Section::NameServers);
            } else {
                for part in value.split([',', ' ', '\t']) {
                    if let Some(ns) = parse_nameserver_token(part) {
                        push_unique_ci(&mut parsed.name_servers, seen_ns, ns);
                    }
                }
                *section = None;
            }
            true
        }
        "creation date"
        | "created"
        | "created on"
        | "created date"
        | "domain record activated"
        | "registered"
        | "registered on"
        | "registered date"
        | "registration time"
        | "registration date"
        | "domain registration date"
        | "record created"
        | "record created on"
        | "entry created" => {
            if parsed.creation_date.is_none() {
                parsed.creation_date = parse_whois_date(value);
            }
            *section = None;
            true
        }
        "updated date"
        | "last updated"
        | "last-update"
        | "last update"
        | "last modified"
        | "modified"
        | "changed"
        | "domain record last updated"
        | "domain last updated date"
        | "record last updated"
        | "record last updated on" => {
            if parsed.updated_date.is_none() {
                parsed.updated_date = parse_whois_date(value);
            }
            *section = None;
            true
        }
        "registry expiry date"
        | "registrar registration expiration date"
        | "expiration date"
        | "expiry date"
        | "expires"
        | "expires on"
        | "domain expires"
        | "domain expiration date"
        | "expiration time"
        | "paid-till"
        | "expire date"
        | "expire"
        | "renewal date"
        | "valid until" => {
            if parsed.expiration_date.is_none() {
                parsed.expiration_date = parse_whois_date(value);
            }
            *section = None;
            true
        }
        _ => false,
    }
}

fn normalize_key(key: &str) -> String {
    key.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn parse_nameserver_token(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    let cleaned = token.trim_end_matches('.');
    if looks_like_hostname(cleaned) {
        Some(token.to_owned())
    } else {
        None
    }
}

fn looks_like_hostname(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn push_unique_ci(list: &mut Vec<String>, seen: &mut HashSet<String>, item: String) {
    if list.len() >= MAX_NAME_SERVERS {
        return;
    }
    if seen.insert(item.to_ascii_lowercase()) {
        list.push(item);
    }
}

fn extract_emails_from_line(line: &str, out: &mut BTreeSet<String>) {
    for raw_token in line.split_whitespace() {
        let token = raw_token
            .trim_matches(|c: char| {
                matches!(
                    c,
                    '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\''
                )
            })
            .trim_end_matches('.');
        let token = token
            .strip_prefix("mailto:")
            .or_else(|| token.strip_prefix("MAILTO:"))
            .unwrap_or(token);
        if is_plausible_email(token) && !out.contains(token) {
            out.insert(token.to_owned());
        }
    }
}

fn is_plausible_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    let local_ok = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'));
    if !local_ok {
        return false;
    }
    if !looks_like_hostname(domain) {
        return false;
    }
    let Some((_, tld)) = domain.rsplit_once('.') else {
        return false;
    };
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn first_meaningful_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('%') && !line.starts_with('#'))
        .map(str::to_owned)
}

pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut s = text.to_owned();
    if let Some((idx, _)) = s.char_indices().nth(max_chars) {
        s.truncate(idx);
    }
    s
}

/// Parses dates in the formats returned by port-43 WHOIS servers across gTLDs and ccTLDs.
pub(crate) fn parse_whois_date(raw: &str) -> Option<RdapDate> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(date) = RdapDate::parse(text) {
        return Some(date);
    }

    // Strip trailing `#id` comments (Registro.br: `19980512 #12345`) and detect trailing timezone
    // labels such as `UTC`, `GMT`, `(UTC)`, `(JST)`.
    let without_comment = text.split('#').next().unwrap_or(text).trim();
    let (core, explicit_offset) = strip_trailing_tz(without_comment);

    if let Some(date) = RdapDate::parse(core) {
        return Some(match (date, explicit_offset) {
            (RdapDate::Naive(naive), Some(offset)) => offset
                .from_local_datetime(&naive)
                .single()
                .map(RdapDate::Aware)
                .unwrap_or(RdapDate::Naive(naive)),
            (other, _) => other,
        });
    }

    // Aware datetime formats with space instead of `T` or slash/dot date separators.
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%#z",
        "%Y/%m/%d %H:%M:%S%.f%z",
        "%d-%b-%Y %H:%M:%S %z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(core, fmt) {
            return Some(RdapDate::Aware(dt));
        }
    }

    // Naive datetime formats.
    for fmt in [
        "%Y/%m/%d %H:%M:%S%.f",
        "%Y.%m.%d %H:%M:%S%.f",
        "%d-%b-%Y %H:%M:%S",
        "%d-%B-%Y %H:%M:%S",
        "%d.%m.%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%a %b %e %H:%M:%S %Y",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(core, fmt) {
            return Some(apply_offset(naive, explicit_offset));
        }
    }

    // Date-only formats (midnight, matching python-whois).
    for fmt in [
        "%d-%b-%Y",
        "%d-%B-%Y",
        "%Y-%m-%d",
        "%Y/%m/%d",
        "%Y.%m.%d",
        "%Y%m%d",
        "%d.%m.%Y",
        "%d/%m/%Y",
        "%a %b %e %Y",
        "%b %e %Y",
        "%d %b %Y",
    ] {
        if let Ok(date) = NaiveDate::parse_from_str(core, fmt)
            && let Some(naive) = date.and_hms_opt(0, 0, 0)
        {
            return Some(apply_offset(naive, explicit_offset));
        }
    }

    None
}

fn apply_offset(naive: NaiveDateTime, offset: Option<FixedOffset>) -> RdapDate {
    match offset {
        Some(off) => off
            .from_local_datetime(&naive)
            .single()
            .map(RdapDate::Aware)
            .unwrap_or(RdapDate::Naive(naive)),
        None => RdapDate::Naive(naive),
    }
}

fn strip_trailing_tz(text: &str) -> (&str, Option<FixedOffset>) {
    let trimmed = text.trim();
    for (suffix, secs) in [
        ("(UTC)", 0),
        ("(GMT)", 0),
        ("(JST)", 9 * 3600),
        (" UTC", 0),
        (" GMT", 0),
        (" JST", 9 * 3600),
        (" CLST", -3 * 3600),
        (" CLT", -4 * 3600),
        (" EST", -5 * 3600),
        (" EDT", -4 * 3600),
    ] {
        if let Some(prefix) = trimmed
            .len()
            .checked_sub(suffix.len())
            .filter(|_| trimmed.to_ascii_uppercase().ends_with(suffix))
            .map(|len| trimmed[..len].trim_end())
        {
            return (prefix, FixedOffset::east_opt(secs));
        }
    }
    (trimmed, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_educause_edu_whois() {
        let text = "\
This Registry database contains ONLY .EDU domains.

Domain Name: EXAMPLE.EDU

Registrant:
\tExample University
\t100 College Way
\tAnytown, MA 02139
\tUSA

Administrative Contact:
\tNetwork Operations
\tnoc@example.edu

Name Servers:
\tNS1.EXAMPLE.EDU
\tNS2.EXAMPLE.EDU

Domain record activated:    23-May-1985
Domain record last updated: 15-Oct-2024
Domain expires:             31-Jul-2026
";
        let parsed = parse_whois_text(text);
        assert_eq!(parsed.domain_name.as_deref(), Some("EXAMPLE.EDU"));
        assert_eq!(parsed.registrar, None);
        assert_eq!(parsed.name_servers, ["NS1.EXAMPLE.EDU", "NS2.EXAMPLE.EDU"]);
        assert_eq!(parsed.emails, ["noc@example.edu"]);
        assert_eq!(
            parsed.creation_date.map(|d| d.isoformat()).as_deref(),
            Some("1985-05-23 00:00:00")
        );
        assert_eq!(
            parsed.updated_date.map(|d| d.isoformat()).as_deref(),
            Some("2024-10-15 00:00:00")
        );
        assert_eq!(
            parsed.expiration_date.map(|d| d.isoformat()).as_deref(),
            Some("2026-07-31 00:00:00")
        );
    }

    #[test]
    fn parses_nominet_uk_and_jprs_jp_and_br_formats() {
        let uk = "\
    Domain name:
        example.co.uk

    Registrar:
        Example Ltd [Tag = EXAMPLE]

    Relevant dates:
        Registered on: 01-Aug-1996
        Expiry date:  01-Aug-2026
        Last updated:  15-Jul-2024

    Name servers:
        ns1.example.co.uk
        ns2.example.co.uk
";
        let parsed = parse_whois_text(uk);
        assert_eq!(parsed.domain_name.as_deref(), Some("example.co.uk"));
        assert_eq!(
            parsed.registrar.as_deref(),
            Some("Example Ltd [Tag = EXAMPLE]")
        );
        assert_eq!(
            parsed.name_servers,
            ["ns1.example.co.uk", "ns2.example.co.uk"]
        );
        assert_eq!(
            parsed.creation_date.map(|d| d.isoformat()).as_deref(),
            Some("1996-08-01 00:00:00")
        );
        assert_eq!(
            parsed.updated_date.map(|d| d.isoformat()).as_deref(),
            Some("2024-07-15 00:00:00")
        );
        assert_eq!(
            parsed.expiration_date.map(|d| d.isoformat()).as_deref(),
            Some("2026-08-01 00:00:00")
        );

        let jp = "\
[Domain Name]                   EXAMPLE.JP
[Created on]                    2001/05/01
[Last Updated]                  2024/05/01 01:05:06 (JST)
[Expires on]                    2026/05/31
[Name Server]                   ns1.example.jp
";
        let parsed = parse_whois_text(jp);
        assert_eq!(parsed.domain_name.as_deref(), Some("EXAMPLE.JP"));
        assert_eq!(parsed.name_servers, ["ns1.example.jp"]);
        assert_eq!(
            parsed.creation_date.map(|d| d.isoformat()).as_deref(),
            Some("2001-05-01 00:00:00")
        );
        assert_eq!(
            parsed.updated_date.map(|d| d.isoformat()).as_deref(),
            Some("2024-05-01 01:05:06+09:00")
        );
        assert_eq!(
            parsed.expiration_date.map(|d| d.isoformat()).as_deref(),
            Some("2026-05-31 00:00:00")
        );

        let br = "\
domain:      example.com.br
nserver:     ns1.example.com.br
created:     19980512 #12345
changed:     20240501
expires:     20260512
";
        let parsed = parse_whois_text(br);
        assert_eq!(parsed.domain_name.as_deref(), Some("example.com.br"));
        assert_eq!(
            parsed.creation_date.map(|d| d.isoformat()).as_deref(),
            Some("1998-05-12 00:00:00")
        );
    }

    #[test]
    fn detects_authoritative_not_found_replies() {
        assert_eq!(
            detect_not_found("Domain: unregistered-xyz.de\nStatus: free\n").as_deref(),
            Some("Domain: unregistered-xyz.de")
        );
        assert_eq!(
            detect_not_found("NO MATCH: no-such-school.edu\n").as_deref(),
            Some("NO MATCH: no-such-school.edu")
        );
        assert_eq!(
            detect_not_found("No match for \"NOPE.COM\".\n").as_deref(),
            Some("No match for \"NOPE.COM\".")
        );
        assert_eq!(
            detect_not_found("% No match for nope.br\n").as_deref(),
            Some("% No match for nope.br")
        );
        assert_eq!(
            detect_not_found("Domain Name: EXAMPLE.COM\nRegistrar: Example\n"),
            None
        );
    }

    #[test]
    fn production_referral_validation_rejects_ips_ports_and_urls() {
        let client = WhoisClient::new(
            DEFAULT_WHOIS_SERVER,
            Duration::from_secs(5),
            Duration::from_secs(60),
        );
        assert_eq!(
            client.validate_referral("whois.educause.edu").as_deref(),
            Some("whois.educause.edu:43")
        );
        assert_eq!(client.validate_referral("169.254.169.254"), None);
        assert_eq!(client.validate_referral("127.0.0.1:4343"), None);
        assert_eq!(client.validate_referral("whois.example.com:8080"), None);
        assert_eq!(client.validate_referral("localhost"), None);
    }

    #[test]
    fn loopback_referral_validation_never_escapes_to_internet() {
        let client = WhoisClient::new(
            "127.0.0.1:4343",
            Duration::from_secs(5),
            Duration::from_secs(60),
        );
        assert_eq!(
            client.validate_referral("127.0.0.1:4344").as_deref(),
            Some("127.0.0.1:4344")
        );
        assert_eq!(client.validate_referral("whois.markmonitor.com"), None);
        assert_eq!(client.validate_referral("192.0.2.1:43"), None);
    }

    #[tokio::test]
    async fn slow_whois_server_times_out_cleanly() {
        // Accept a connection and never write anything until the test drops the sender.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("addr");
        let (hold_tx, mut hold_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            tokio::select! {
                accepted = listener.accept() => {
                    let (_socket, _) = accepted.expect("accepts");
                    // Wait until the client finishes timing out and drops the sender.
                    let _closed = hold_rx.await.err();
                }
                _ = &mut hold_rx => {}
            }
        });

        let client = WhoisClient::new(
            &addr.to_string(),
            Duration::from_millis(50),
            Duration::from_secs(60),
        );
        let outcome = client.query("example.edu").await;
        drop(hold_tx);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("stub server stops in time")
            .expect("server stops");

        match outcome {
            WhoisQuery::Failed(err) => {
                assert!(
                    err.contains("timed out"),
                    "expected timeout error, got: {err}"
                );
            }
            other => panic!("expected Failed on timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn oversized_whois_response_is_capped() {
        let iana = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let iana_addr = iana.local_addr().expect("addr");
        let tld = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let tld_addr = tld.local_addr().expect("addr");

        let iana_task = tokio::spawn(async move {
            let (mut sock, _) = iana.accept().await.expect("accepts");
            let mut buf = [0u8; 256];
            let _n = sock.read(&mut buf).await.expect("reads");
            let reply = format!("refer: {tld_addr}\r\n");
            sock.write_all(reply.as_bytes()).await.expect("writes");
        });
        let tld_task = tokio::spawn(async move {
            let (mut sock, _) = tld.accept().await.expect("accepts");
            let mut buf = [0u8; 256];
            let _n = sock.read(&mut buf).await.expect("reads");
            let mut reply =
                String::from("Domain Name: BIG.EDU\r\nDomain record activated: 23-May-1985\r\n");
            // Send well over MAX_RESPONSE_BYTES of padding after the header, followed by fields
            // that must be truncated away.
            reply.push_str(&"% comment line\r\n".repeat(30_000));
            reply.push_str("Registrar: Past Cap\r\nName Server: NS-PAST-CAP.EDU\r\n");
            // The client stops reading at MAX_RESPONSE_BYTES and closes early, so broken pipe is expected.
            drop(sock.write_all(reply.as_bytes()).await);
        });

        let client = WhoisClient::new(
            &iana_addr.to_string(),
            Duration::from_secs(5),
            Duration::from_secs(60),
        );
        let logs = ace_testkit::LogCapture::this_thread();
        let outcome = client.query("big.edu").await;
        let log_text = logs.text();

        match outcome {
            WhoisQuery::Found(parsed) => {
                assert_eq!(parsed.domain_name.as_deref(), Some("BIG.EDU"));
                assert_eq!(
                    parsed.creation_date.map(|d| d.isoformat()).as_deref(),
                    Some("1985-05-23 00:00:00")
                );
                assert_eq!(parsed.registrar, None);
                assert!(
                    parsed.name_servers.is_empty(),
                    "past-cap nameserver must be truncated away, got {:?}",
                    parsed.name_servers
                );
            }
            other => panic!("expected Found despite oversized tail, got {other:?}"),
        }
        assert!(
            log_text.contains("WARN")
                && log_text.contains("WHOIS response reached size cap; truncating"),
            "expected truncation warning in logs, got:\n{log_text}"
        );
        tokio::time::timeout(Duration::from_secs(5), iana_task)
            .await
            .expect("iana stub stops in time")
            .expect("iana");
        tokio::time::timeout(Duration::from_secs(5), tld_task)
            .await
            .expect("tld stub stops in time")
            .expect("tld");
    }

    #[test]
    fn negative_tld_cache_uses_short_ttl_and_never_overwrites_unexpired_server() {
        let client = WhoisClient::new(
            DEFAULT_WHOIS_SERVER,
            Duration::from_secs(5),
            Duration::from_secs(24 * 3600),
        );
        assert_eq!(
            client.tld_cache_ttl(&Some("whois.educause.edu:43".to_owned())),
            Duration::from_secs(24 * 3600)
        );
        assert_eq!(client.tld_cache_ttl(&None), NEGATIVE_TLD_CACHE_TTL);

        // Unexpired positive entry is preserved when a concurrent lookup attempts to cache None.
        client.store_tld_cache("edu", Some("whois.educause.edu:43".to_owned()));
        client.store_tld_cache("edu", None);
        let cached = client
            .tld_cache
            .lock()
            .expect("lock")
            .get("edu")
            .and_then(|(_, server)| server.clone());
        assert_eq!(cached.as_deref(), Some("whois.educause.edu:43"));

        // A positive lookup can replace a cached None entry.
        client.store_tld_cache("aq", None);
        client.store_tld_cache("aq", Some("whois.aq.example:43".to_owned()));
        let replaced = client
            .tld_cache
            .lock()
            .expect("lock")
            .get("aq")
            .and_then(|(_, server)| server.clone());
        assert_eq!(replaced.as_deref(), Some("whois.aq.example:43"));

        // store_tld_cache evicts expired negative entries while keeping unexpired positive ones.
        let evicting = WhoisClient::new(
            DEFAULT_WHOIS_SERVER,
            Duration::from_secs(5),
            Duration::from_secs(24 * 3600),
        )
        .with_negative_tld_ttl(Duration::ZERO);
        evicting.store_tld_cache("edu", Some("whois.educause.edu:43".to_owned()));
        evicting.store_tld_cache("aq", None);
        evicting.store_tld_cache(
            "org",
            Some("whois.publicinterestregistry.org:43".to_owned()),
        );
        let cache = evicting.tld_cache.lock().expect("lock");
        assert!(
            !cache.contains_key("aq"),
            "store_tld_cache should evict expired negative TLD entry"
        );
        assert_eq!(
            cache.get("edu").and_then(|(_, server)| server.as_deref()),
            Some("whois.educause.edu:43")
        );
        assert_eq!(
            cache.get("org").and_then(|(_, server)| server.as_deref()),
            Some("whois.publicinterestregistry.org:43")
        );
    }

    #[tokio::test]
    async fn resolve_tld_server_evicts_expired_negative_entry_and_keeps_positive_entry() {
        let root = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let root_addr = root.local_addr().expect("addr");
        let queries = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorded = std::sync::Arc::clone(&queries);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

        let replies = vec![
            "refer: 127.0.0.1:4345\r\n".to_owned(),
            "% IANA WHOIS server\ndomain: AQ\nstatus: ACTIVE\n".to_owned(),
            "refer: 127.0.0.1:4346\r\n".to_owned(),
        ];
        let server = tokio::spawn(async move {
            let mut next = replies.into_iter();
            loop {
                let (mut sock, _) = tokio::select! {
                    accepted = root.accept() => accepted.expect("accepts"),
                    _ = &mut stop_rx => break,
                };
                let mut buf = [0u8; 256];
                let n = sock.read(&mut buf).await.expect("reads");
                let query = String::from_utf8_lossy(&buf[..n]).trim().to_owned();
                recorded.lock().expect("lock").push(query);
                let reply = next.next().unwrap_or_default();
                sock.write_all(reply.as_bytes()).await.expect("writes");
            }
        });

        let client = WhoisClient::new(
            &root_addr.to_string(),
            Duration::from_secs(5),
            Duration::from_secs(24 * 3600),
        )
        .with_negative_tld_ttl(Duration::ZERO);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        // Positive referral is cached for tld_ttl.
        let edu1 = client
            .resolve_tld_server("edu", deadline)
            .await
            .expect("edu lookup 1");
        assert_eq!(edu1.as_deref(), Some("127.0.0.1:4345"));

        // Authoritative negative reply is stored with negative_tld_ttl (0s here).
        let aq1 = client
            .resolve_tld_server("aq", deadline)
            .await
            .expect("aq lookup 1");
        assert_eq!(aq1, None);

        // Next resolve_tld_server evicts the expired negative entry and re-queries root WHOIS.
        let aq2 = client
            .resolve_tld_server("aq", deadline)
            .await
            .expect("aq lookup 2");
        assert_eq!(aq2.as_deref(), Some("127.0.0.1:4346"));

        // Positive entry stays cached across the eviction without re-querying root WHOIS.
        let edu2 = client
            .resolve_tld_server("edu", deadline)
            .await
            .expect("edu lookup 2");
        assert_eq!(edu2.as_deref(), Some("127.0.0.1:4345"));

        drop(stop_tx);
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("stub server stops in time")
            .expect("server stops");

        assert_eq!(*queries.lock().expect("lock"), ["edu", "aq", "aq"]);
    }

    #[test]
    fn caps_nameservers_and_deduplicates_emails_across_parse_and_merge() {
        let mut text = String::from("Domain Name: MANY.EDU\n");
        for i in 0..150 {
            text.push_str(&format!("Name Server: NS{i:03}.MANY.EDU\n"));
            if i == 1 {
                // Mixed-case duplicates before the cap must not consume slots or duplicate entries.
                text.push_str("Name Server: ns000.many.edu\nName Server: ns001.many.edu\n");
            }
        }
        for i in 0..30 {
            text.push_str(&format!(
                "Contact: user{i:02}@many.edu user{i:02}@many.edu\n"
            ));
        }

        let parsed = parse_whois_text(&text);
        assert_eq!(parsed.name_servers.len(), 100);
        assert_eq!(parsed.name_servers[0], "NS000.MANY.EDU");
        assert_eq!(parsed.name_servers[2], "NS002.MANY.EDU");
        assert_eq!(parsed.name_servers[99], "NS099.MANY.EDU");
        assert_eq!(parsed.emails.len(), MAX_EMAILS);
        assert_eq!(parsed.emails[0], "user00@many.edu");
        assert_eq!(parsed.emails[MAX_EMAILS - 1], "user19@many.edu");

        let mut base = WhoisParsed {
            name_servers: (0..70).map(|i| format!("NS{i:03}.BASE.EDU")).collect(),
            ..WhoisParsed::default()
        };
        let mut other_ns: Vec<String> = (0..10).map(|i| format!("ns{i:03}.base.edu")).collect();
        other_ns.extend((70..140).map(|i| format!("NS{i:03}.REG.EDU")));
        let other = WhoisParsed {
            name_servers: other_ns,
            ..WhoisParsed::default()
        };
        base.merge_from(other);
        assert_eq!(base.name_servers.len(), 100);
        assert_eq!(base.name_servers[0], "NS000.BASE.EDU");
        assert_eq!(base.name_servers[70], "NS070.REG.EDU");
        assert_eq!(base.name_servers[99], "NS099.REG.EDU");
    }

    #[tokio::test]
    async fn non_loopback_exchange_rejects_disallowed_port_and_non_global_ip() {
        let bad_port = WhoisClient::new(
            "whois.example.test:8080",
            Duration::from_secs(5),
            Duration::from_secs(60),
        );
        match bad_port.query("example.edu").await {
            WhoisQuery::Failed(err) => {
                assert!(
                    err.contains("disallowed port 8080"),
                    "expected disallowed port error, got: {err}"
                );
            }
            other => panic!("expected Failed for non-43 port, got {other:?}"),
        }

        let metadata_ip = WhoisClient::new(
            "169.254.169.254:43",
            Duration::from_secs(5),
            Duration::from_secs(60),
        );
        match metadata_ip.query("example.edu").await {
            WhoisQuery::Failed(err) => {
                assert!(
                    err.contains("no allowed address resolved"),
                    "expected non-global IP rejection, got: {err}"
                );
            }
            other => panic!("expected Failed for link-local metadata IP, got {other:?}"),
        }
    }
}
