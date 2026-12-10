//! Logs and spans for the pool and core processes (PLAN.md 2.22, 8.2).
//!
//! `init` sends log lines to stderr, filtered by `ACE_RS_LOG`. `ACE_RS_LOG_FORMAT=json` switches
//! stderr to one JSON object per line with no ANSI colour codes (for CloudWatch Logs, fixing #62),
//! keeping every span and event field. `Telemetry::start_export` then exports every span to an
//! OpenTelemetry collector over OTLP/HTTP, when `ACE_RS_OTLP_ENDPOINT` (such as
//! `http://collector:4318` or a local ADOT collector) is set. Export starts threads, its batch
//! processor's and its HTTP client's, so a contained process calls it after containment, and those
//! threads inherit the process's Landlock rules. A parser's task process doesn't export at all: it
//! may not start a thread, and its supervisor's spans cover the task. It logs through
//! `init_task_process` instead, one line of JSON on stderr for each event, which its supervisor
//! logs again (`crate::task_log`).
//!
//! The task process and its supervisor both apply `ACE_RS_LOG` (which the supervisor passes to
//! each task process). Because the supervisor relays each task event under its own target and
//! level, turning a module up in `ACE_RS_LOG` reaches its lines in a task process too.
//!
//! A span carries the identifiers 1.22 gave it: the root, the observable and the module, and
//! now the task id too. Trace IDs carry a 32-bit Unix epoch second prefix (`XRayIdGenerator`), so
//! they are valid for both AWS X-Ray and standard W3C OTLP collectors. Context propagates in both
//! W3C (`traceparent`/`tracestate`) and AWS X-Ray (`x-amzn-trace-id`, plus SQS's `AWSTraceHeader`)
//! formats across HTTP calls (`trace_headers`), SQS message metadata (`trace_metadata`,
//! `set_parent_from_metadata`) and Lambda invocations (`extract_xray_header`).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opentelemetry::propagation::text_map_propagator::FieldIter;
use opentelemetry::propagation::{
    Extractor, Injector, TextMapCompositePropagator, TextMapPropagator,
};
use opentelemetry::trace::{
    SpanContext, SpanId, TraceContextExt as _, TraceFlags, TraceId, TraceState, TracerProvider as _,
};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{
    BatchSpanProcessor, IdGenerator, RandomIdGenerator, SdkTracerProvider, Span, SpanData,
    SpanProcessor,
};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

/// The variable that names the collector's OTLP/HTTP endpoint.
pub const OTLP_ENDPOINT_VAR: &str = "ACE_RS_OTLP_ENDPOINT";

/// The variable that holds the log filter, in tracing's `EnvFilter` syntax.
pub const LOG_VAR: &str = "ACE_RS_LOG";

/// The variable that selects stderr's log format: `text` (default) or `json`.
pub const LOG_FORMAT_VAR: &str = "ACE_RS_LOG_FORMAT";

/// The HTTP header AWS X-Ray carries trace context in.
pub const XRAY_TRACE_HEADER: &str = "x-amzn-trace-id";

/// The SQS system attribute AWS X-Ray carries trace context in.
pub const SQS_XRAY_TRACE_ATTR: &str = "AWSTraceHeader";

/// The Lambda environment variable AWS X-Ray carries the invocation's trace context in.
pub const XRAY_TRACE_ENV: &str = "_X_AMZN_TRACE_ID";

/// Bound on one OTLP/HTTP export request so shutdown and flush never hang on an unreachable
/// collector.
const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// How stderr log lines are formatted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Text,
    Json,
}

fn log_format() -> LogFormat {
    log_format_of(std::env::var(LOG_FORMAT_VAR).ok().as_deref())
}

fn log_format_of(var: Option<&str>) -> LogFormat {
    match var.map(str::trim).filter(|v| !v.is_empty()) {
        None => LogFormat::Text,
        Some(v) if v.eq_ignore_ascii_case("text") => LogFormat::Text,
        Some(v) if v.eq_ignore_ascii_case("json") => LogFormat::Json,
        Some(other) => {
            // logging isn't set up yet
            eprintln!("{LOG_FORMAT_VAR} must be 'text' or 'json' (got {other:?}); logging as text");
            LogFormat::Text
        }
    }
}

/// Builds the stderr formatting layer for `format`. In JSON mode ANSI colour codes are disabled
/// (#62) and both the current span and the full span stack are kept as structured JSON objects.
fn fmt_layer<S, W>(format: LogFormat, writer: W) -> Box<dyn Layer<S> + Send + Sync + 'static>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + Send + Sync + 'static,
{
    match format {
        LogFormat::Text => tracing_subscriber::fmt::layer().with_writer(writer).boxed(),
        LogFormat::Json => tracing_subscriber::fmt::layer()
            .json()
            .with_ansi(false)
            .with_current_span(true)
            .with_span_list(true)
            .with_writer(writer)
            .boxed(),
    }
}

/// Generates 128-bit trace IDs whose top 32 bits are the Unix epoch time in seconds, as AWS X-Ray
/// requires, while remaining valid W3C trace IDs for any OpenTelemetry collector.
#[derive(Debug, Default)]
pub struct XRayIdGenerator {
    random: RandomIdGenerator,
}

impl XRayIdGenerator {
    /// Replaces the top 4 bytes of `random` with big-endian `epoch_secs`, ensuring the result is
    /// never the all-zero invalid trace ID.
    fn trace_id_at(epoch_secs: u32, random: TraceId) -> TraceId {
        let mut bytes = random.to_bytes();
        bytes[..4].copy_from_slice(&epoch_secs.to_be_bytes());
        if bytes == [0u8; 16] {
            bytes[15] = 1;
        }
        TraceId::from_bytes(bytes)
    }
}

impl IdGenerator for XRayIdGenerator {
    fn new_trace_id(&self) -> TraceId {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        Self::trace_id_at(secs, self.random.new_trace_id())
    }

    fn new_span_id(&self) -> SpanId {
        self.random.new_span_id()
    }
}

/// Propagates trace context in AWS X-Ray's `x-amzn-trace-id` format
/// (`Root=1-<8 hex>-<24 hex>;Parent=<16 hex>;Sampled=<0|1>`), and also accepts SQS's
/// `AWSTraceHeader` key on extraction.
#[derive(Debug, Default)]
pub struct XRayPropagator;

impl XRayPropagator {
    fn fields_slice() -> &'static [String] {
        static FIELDS: OnceLock<[String; 1]> = OnceLock::new();
        FIELDS.get_or_init(|| [XRAY_TRACE_HEADER.to_owned()])
    }
}

/// Formats a valid span context as an AWS X-Ray trace header value.
pub fn format_xray_header(span_context: &SpanContext) -> Option<String> {
    if !span_context.is_valid() {
        return None;
    }
    let trace_hex = span_context.trace_id().to_string();
    let sampled = if span_context.is_sampled() { '1' } else { '0' };
    Some(format!(
        "Root=1-{}-{};Parent={};Sampled={sampled}",
        &trace_hex[..8],
        &trace_hex[8..],
        span_context.span_id(),
    ))
}

/// Parses an AWS X-Ray trace header value (`Root=1-<8>-<24>;Parent=<16>;Sampled=<0|1|?>`) into a
/// remote `SpanContext`, returning `None` if `Root` or `Parent` is missing or malformed.
fn parse_xray_header(header: &str) -> Option<SpanContext> {
    let mut trace_id: Option<TraceId> = None;
    let mut parent_id: Option<SpanId> = None;
    let mut flags = TraceFlags::default();
    for part in header.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part.split_once('=')?;
        let (key, value) = (key.trim(), value.trim());
        if key.eq_ignore_ascii_case("Root") {
            if trace_id.is_some() {
                return None;
            }
            let mut segments = value.split('-');
            let version = segments.next()?;
            let ts = segments.next()?;
            let rand = segments.next()?;
            if version != "1"
                || segments.next().is_some()
                || ts.len() != 8
                || rand.len() != 24
                || !ts.bytes().all(|b| b.is_ascii_hexdigit())
                || !rand.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            let mut hex = String::with_capacity(32);
            hex.push_str(&ts.to_ascii_lowercase());
            hex.push_str(&rand.to_ascii_lowercase());
            let parsed = TraceId::from_hex(&hex).ok()?;
            if parsed == TraceId::INVALID {
                return None;
            }
            trace_id = Some(parsed);
        } else if key.eq_ignore_ascii_case("Parent") {
            if parent_id.is_some() || value.len() != 16 {
                return None;
            }
            if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let parsed = SpanId::from_hex(&value.to_ascii_lowercase()).ok()?;
            if parsed == SpanId::INVALID {
                return None;
            }
            parent_id = Some(parsed);
        } else if key.eq_ignore_ascii_case("Sampled") {
            flags = match value {
                "1" => TraceFlags::SAMPLED,
                "0" | "?" => TraceFlags::default(),
                _ => return None,
            };
        }
        // Extra AWS keys (`Self`, `Lineage`, etc.) are ignored.
    }
    Some(SpanContext::new(
        trace_id?,
        parent_id?,
        flags,
        true,
        TraceState::default(),
    ))
}

impl TextMapPropagator for XRayPropagator {
    fn inject_context(&self, cx: &opentelemetry::Context, injector: &mut dyn Injector) {
        if let Some(value) = format_xray_header(cx.span().span_context()) {
            injector.set(XRAY_TRACE_HEADER, value);
        }
    }

    fn extract_with_context(
        &self,
        cx: &opentelemetry::Context,
        extractor: &dyn Extractor,
    ) -> opentelemetry::Context {
        let raw = extractor
            .get(XRAY_TRACE_HEADER)
            .or_else(|| extractor.get(SQS_XRAY_TRACE_ATTR))
            .or_else(|| {
                extractor
                    .keys()
                    .into_iter()
                    .find(|k| {
                        k.eq_ignore_ascii_case(XRAY_TRACE_HEADER)
                            || k.eq_ignore_ascii_case(SQS_XRAY_TRACE_ATTR)
                    })
                    .and_then(|k| extractor.get(k))
            });
        match raw.and_then(parse_xray_header) {
            Some(span_context) => cx.with_remote_span_context(span_context),
            None => cx.clone(),
        }
    }

    fn fields(&self) -> FieldIter<'_> {
        FieldIter::new(Self::fields_slice())
    }
}

/// Composite propagator for HTTP, SQS metadata and Lambda: writes both W3C (`traceparent`) and
/// AWS X-Ray (`x-amzn-trace-id`) headers, and extracts either (preferring W3C when both are
/// present).
pub fn propagator() -> TextMapCompositePropagator {
    TextMapCompositePropagator::new(vec![
        Box::new(XRayPropagator),
        Box::new(TraceContextPropagator::new()),
    ])
}

/// Normalizes `ACE_RS_OTLP_ENDPOINT` to the OTLP/HTTP traces URL without doubling `/v1/traces`.
fn otlp_traces_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    if trimmed.ends_with("/v1/traces") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/v1/traces")
    }
}

/// The log filter: `ACE_RS_LOG` when it is set and not empty, else `default_filter`.
fn filter(default_filter: &str) -> EnvFilter {
    filter_of(std::env::var(LOG_VAR).ok().as_deref(), default_filter)
}

/// The filter `var`, `ACE_RS_LOG`'s value, makes, or `default_filter`'s when it is unset, empty or
/// doesn't parse. An empty filter would turn every line off, and a supervisor whose own variable
/// is unset passes its task processes an empty one. Fallback relayed events
/// (`crate::task_log::FALLBACK_TARGET`) pass up to the filter's own maximum enabled level unless
/// `ACE_RS_LOG` explicitly configures `crate::task_log::TARGET` or `FALLBACK_TARGET`.
fn filter_of(var: Option<&str>, default_filter: &str) -> EnvFilter {
    let parsed_var = var.filter(|v| !v.trim().is_empty());
    let (filter, explicit_fallback) = match parsed_var {
        Some(var) => match EnvFilter::try_new(var) {
            Ok(filter) => (
                filter,
                var.contains(crate::task_log::TARGET)
                    || var.contains(crate::task_log::FALLBACK_TARGET),
            ),
            Err(e) => {
                // logging isn't set up yet
                eprintln!("{LOG_VAR} doesn't parse ({e}); logging at {default_filter}");
                (EnvFilter::new(default_filter), false)
            }
        },
        None => (EnvFilter::new(default_filter), false),
    };
    if explicit_fallback {
        return filter;
    }
    let level = match filter.max_level_hint() {
        Some(tracing::level_filters::LevelFilter::OFF) => return filter,
        Some(tracing::level_filters::LevelFilter::ERROR) => "error",
        Some(tracing::level_filters::LevelFilter::WARN) => "warn",
        Some(tracing::level_filters::LevelFilter::INFO) => "info",
        Some(tracing::level_filters::LevelFilter::DEBUG) => "debug",
        Some(tracing::level_filters::LevelFilter::TRACE) | None => "trace",
    };
    match format!("{}={level}", crate::task_log::FALLBACK_TARGET).parse() {
        Ok(fallback) => filter.add_directive(fallback),
        // a constant target and level name
        Err(e) => {
            // logging isn't set up yet
            eprintln!("the fallback relay directive doesn't parse: {e}");
            filter
        }
    }
}

/// Starts a task process's logging: each event `ACE_RS_LOG` (default `info`) lets through, as a
/// line of JSON on stderr, which the supervisor reads (`crate::task_log`). It starts no thread
/// and needs nothing but stderr, so a contained process keeps it.
pub fn init_task_process() {
    let installed = tracing_subscriber::registry()
        .with(crate::task_log::TaskLogLayer::new(std::io::stderr))
        .with(filter("info"))
        .try_init();
    if let Err(e) = installed {
        // another subscriber is in place, which this line may not reach
        eprintln!("logging was already set up: {e}");
    }
}

/// A span processor that drops spans until export starts, then hands them to the batch
/// processor `start_export` makes. It lets the OpenTelemetry layer be in place from the start,
/// so every span has a trace context to propagate, without starting a thread until export.
#[derive(Debug, Clone, Default)]
struct Deferred {
    batch: Arc<OnceLock<BatchSpanProcessor>>,
}

impl SpanProcessor for Deferred {
    fn on_start(&self, span: &mut Span, cx: &opentelemetry::Context) {
        if let Some(batch) = self.batch.get() {
            batch.on_start(span, cx);
        }
    }

    fn on_end(&self, span: SpanData) {
        if let Some(batch) = self.batch.get() {
            batch.on_end(span);
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.batch.get().map_or(Ok(()), SpanProcessor::force_flush)
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.batch
            .get()
            .map_or(Ok(()), |batch| batch.shutdown_with_timeout(timeout))
    }
}

/// The process's logging and, once started, its span export. Dropping it flushes and stops
/// the export.
pub struct Telemetry {
    service: String,
    resource: Resource,
    deferred: Deferred,
    provider: SdkTracerProvider,
}

/// Starts logging to stderr, at `default_filter` unless `ACE_RS_LOG` says otherwise and in the
/// format `ACE_RS_LOG_FORMAT` selects (`text` or `json`), and starts recording spans for export,
/// which `Telemetry::start_export` sends. Starts no thread.
pub fn init(service: &str, default_filter: &str) -> Telemetry {
    let resource = Resource::builder()
        .with_service_name(service.to_owned())
        .build();
    let deferred = Deferred::default();
    let provider = SdkTracerProvider::builder()
        .with_id_generator(XRayIdGenerator::default())
        .with_span_processor(deferred.clone())
        .with_resource(resource.clone())
        .build();
    let installed = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ace-rs")))
        .with(fmt_layer(log_format(), std::io::stderr))
        .with(filter(default_filter))
        .try_init();
    if let Err(e) = installed {
        eprintln!("logging was already set up: {e}");
    }
    opentelemetry::global::set_text_map_propagator(propagator());
    Telemetry {
        service: service.to_owned(),
        resource,
        deferred,
        provider,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("the OTLP exporter: {0}")]
    Exporter(#[from] opentelemetry_otlp::ExporterBuildError),
    #[error("span export has started already")]
    Started,
}

impl Telemetry {
    /// Exports spans to the collector at `ACE_RS_OTLP_ENDPOINT`, if it is set. Returns whether
    /// export started.
    pub fn start_export(&mut self) -> Result<bool, TelemetryError> {
        match std::env::var(OTLP_ENDPOINT_VAR) {
            Ok(endpoint) if !endpoint.is_empty() => {
                self.export_to(&endpoint)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Exports spans to the collector at `endpoint`, such as `http://collector:4318`, from now
    /// on.
    pub fn export_to(&mut self, endpoint: &str) -> Result<(), TelemetryError> {
        let exporter = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_endpoint(otlp_traces_endpoint(endpoint))
            .with_timeout(OTLP_EXPORT_TIMEOUT)
            .build()?;
        let mut batch = BatchSpanProcessor::builder(exporter).build();
        batch.set_resource(&self.resource);
        self.deferred
            .batch
            .set(batch)
            .map_err(|_| TelemetryError::Started)?;
        tracing::info!(service = %self.service, %endpoint, "exporting spans");
        Ok(())
    }

    /// Sends every span ended so far to the collector. Blocks until it has.
    pub fn flush(&self) {
        if let Err(e) = self.provider.force_flush() {
            eprintln!("flushing spans failed: {e}");
        }
    }
}

impl Drop for Telemetry {
    fn drop(&mut self) {
        if let Err(e) = self.provider.shutdown() {
            eprintln!("stopping span export failed: {e}");
        }
    }
}

/// The TCP port of the collector spans go to, for a contained process's sandbox.
pub fn otlp_port() -> Option<u16> {
    let endpoint = std::env::var(OTLP_ENDPOINT_VAR).ok()?;
    let (scheme, rest) = endpoint.split_once("://")?;
    let authority = rest.split('/').next()?;
    match authority.rsplit_once(':') {
        Some((_, port)) => port.parse().ok(),
        None => Some(if scheme == "https" { 443 } else { 80 }),
    }
}

/// The headers that carry the current span's context to the next process (`traceparent` and
/// `x-amzn-trace-id`).
pub fn trace_headers() -> Vec<(String, String)> {
    trace_metadata().into_iter().collect()
}

/// The key-value trace metadata for the current span, suitable for SQS message attributes or HTTP
/// headers.
pub fn trace_metadata() -> BTreeMap<String, String> {
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    let context = tracing::Span::current().context();
    let mut carrier = MapCarrier::default();
    propagator().inject_context(&context, &mut carrier);
    carrier.0
}

/// Extracts a parent OpenTelemetry context from `metadata` (SQS message attributes or HTTP
/// headers), supporting W3C (`traceparent`/`tracestate`), `x-amzn-trace-id` and SQS's
/// `AWSTraceHeader`.
pub fn extract_trace_context(metadata: &BTreeMap<String, String>) -> opentelemetry::Context {
    propagator().extract(&MapExtractor(metadata))
}

/// Extracts a parent OpenTelemetry context from a raw AWS X-Ray trace header value, such as
/// Lambda's `_X_AMZN_TRACE_ID` or SQS's `AWSTraceHeader`.
pub fn extract_xray_header(header: &str) -> opentelemetry::Context {
    let mut map = HashMap::with_capacity(1);
    map.insert(XRAY_TRACE_HEADER.to_owned(), header.to_owned());
    XRayPropagator.extract(&HashMapExtractor(&map))
}

/// Attaches the parent trace context carried in `metadata` to `span`. Returns `true` when a valid
/// remote parent was attached.
pub fn set_parent_from_metadata(span: &tracing::Span, metadata: &BTreeMap<String, String>) -> bool {
    use tracing_opentelemetry::OpenTelemetrySpanExt;
    let parent = extract_trace_context(metadata);
    if !parent.span().span_context().is_valid() {
        return false;
    }
    match span.set_parent(parent) {
        Ok(()) => true,
        Err(e) => {
            tracing::debug!("could not attach parent span from metadata: {e}");
            false
        }
    }
}

#[derive(Default)]
struct MapCarrier(BTreeMap<String, String>);

impl Injector for MapCarrier {
    fn set(&mut self, key: &str, value: String) {
        self.0.insert(key.to_owned(), value);
    }
}

struct MapExtractor<'a>(&'a BTreeMap<String, String>);

impl Extractor for MapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0
            .get(key)
            .or_else(|| {
                self.0
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v)
            })
            .map(String::as_str)
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
}

struct HashMapExtractor<'a>(&'a HashMap<String, String>);

impl Extractor for HashMapExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Level;

    /// Under the filter `var` makes: whether this module's INFO and DEBUG lines are on, and
    /// whether a module target (`ace_mod_yara`) is on at DEBUG.
    fn enabled(var: Option<&str>) -> (bool, bool, bool) {
        let subscriber = tracing_subscriber::registry().with(filter_of(var, "info"));
        tracing::subscriber::with_default(subscriber, || {
            (
                tracing::enabled!(Level::INFO),
                tracing::enabled!(Level::DEBUG),
                tracing::enabled!(target: "ace_mod_yara", Level::DEBUG),
            )
        })
    }

    /// Under the filter `var` makes: whether `crate::task_log::TARGET` is on at INFO and DEBUG,
    /// and whether `crate::task_log::FALLBACK_TARGET` is on at WARN, INFO, and DEBUG.
    fn task_log_enabled(var: Option<&str>) -> ((bool, bool), (bool, bool, bool)) {
        let subscriber = tracing_subscriber::registry().with(filter_of(var, "info"));
        tracing::subscriber::with_default(subscriber, || {
            (
                (
                    tracing::enabled!(target: crate::task_log::TARGET, Level::INFO),
                    tracing::enabled!(target: crate::task_log::TARGET, Level::DEBUG),
                ),
                (
                    tracing::enabled!(target: crate::task_log::FALLBACK_TARGET, Level::WARN),
                    tracing::enabled!(target: crate::task_log::FALLBACK_TARGET, Level::INFO),
                    tracing::enabled!(target: crate::task_log::FALLBACK_TARGET, Level::DEBUG),
                ),
            )
        })
    }

    /// An unset, empty or unreadable `ACE_RS_LOG` logs at the default, where an empty filter would
    /// log nothing; per-target directives filter relayed task events by their own target; plain
    /// `ace_pool::task_log` lines stay filtered by the default level; and fallback events pass up
    /// to the filter's highest enabled level unless overridden.
    #[test]
    fn the_filter_applies_defaults_and_target_directives() {
        assert_eq!(enabled(None), (true, false, false));
        assert_eq!(enabled(Some("")), (true, false, false));
        assert_eq!(enabled(Some("info,ace_pool=loud")), (true, false, false));
        assert_eq!(enabled(Some("warn")), (false, false, false));
        assert_eq!(enabled(Some("debug")), (true, true, true));
        assert_eq!(
            enabled(Some("warn,ace_mod_yara=debug")),
            (false, false, true)
        );

        assert_eq!(
            task_log_enabled(Some("warn")),
            ((false, false), (true, false, false))
        );
        assert_eq!(
            task_log_enabled(Some("warn,ace_monitor=info")),
            ((false, false), (true, true, false))
        );
        assert_eq!(
            task_log_enabled(Some("warn,ace_mod_yara=debug")),
            ((false, false), (true, true, true))
        );
        assert_eq!(
            task_log_enabled(Some("warn,ace_pool::task_log=info")),
            ((true, false), (true, true, false))
        );
        assert_eq!(
            task_log_enabled(Some(
                "warn,ace_monitor=info,ace_pool::task_log::fallback=error"
            )),
            ((false, false), (false, false, false))
        );
        assert_eq!(
            task_log_enabled(Some("warn,ace_monitor=info,ace_pool::task_log=error")),
            ((false, false), (false, false, false))
        );
    }

    /// Fallback relayed events (such as events with more than 64 fields) still reach the log under
    /// target-scoped `ACE_RS_LOG` filters like `info,ace_mod_yara=debug` and `warn,ace_monitor=info`,
    /// while plain `task process: ...` INFO lines remain filtered by the default level.
    #[test]
    fn fallback_events_pass_target_scoped_filters_while_plain_stderr_stays_filtered() {
        let id = crate::task_log::TaskIdentity {
            id: 41,
            root: "0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b".to_owned(),
            module: "yara".to_owned(),
            observable: "file:sample.bin".to_owned(),
        };
        let too_many_fields: serde_json::Map<String, serde_json::Value> = (0..65)
            .map(|i| (format!("f{i}"), serde_json::Value::from(i)))
            .collect();

        // Case 1: `info,ace_mod_yara=debug` with a DEBUG event that falls back.
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry()
            .with(fmt_layer(LogFormat::Json, buf.clone()))
            .with(filter_of(Some("info,ace_mod_yara=debug"), "info"));
        let debug_fallback = crate::task_log::TaskLog {
            level: "DEBUG".to_owned(),
            target: "ace_mod_yara".to_owned(),
            message: "debug fallback event".to_owned(),
            fields: too_many_fields.clone(),
        };
        tracing::subscriber::with_default(subscriber, || {
            let mut lines = crate::task_log::StderrLines::new(id.clone());
            lines.push(&debug_fallback.to_line().expect("line"));
            assert_eq!(lines.finish(), "");
        });
        let raw = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
        let records: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json"))
            .collect();
        assert!(
            records.iter().any(|r| {
                r["level"] == "DEBUG"
                    && r["target"] == crate::task_log::FALLBACK_TARGET
                    && r["fields"]["message"] == "debug fallback event"
                    && r["fields"]["task_target"] == "ace_mod_yara"
            }),
            "DEBUG fallback event was dropped under info,ace_mod_yara=debug: {raw}"
        );

        // Case 2: `warn,ace_monitor=info` with an INFO monitor event that falls back plus a plain
        // stderr line that must stay suppressed under `warn`.
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry()
            .with(fmt_layer(LogFormat::Json, buf.clone()))
            .with(filter_of(Some("warn,ace_monitor=info"), "info"));
        let monitor_fallback = crate::task_log::TaskLog {
            level: "INFO".to_owned(),
            target: "ace_monitor".to_owned(),
            message: "monitor fallback event".to_owned(),
            fields: too_many_fields,
        };
        tracing::subscriber::with_default(subscriber, || {
            let mut lines = crate::task_log::StderrLines::new(id);
            lines.push(b"plain stderr line\n");
            lines.push(&monitor_fallback.to_line().expect("line"));
            assert_eq!(lines.finish(), "plain stderr line");
        });
        let raw = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
        let records: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json"))
            .collect();
        assert!(
            records.iter().any(|r| {
                r["level"] == "INFO"
                    && r["target"] == crate::task_log::FALLBACK_TARGET
                    && r["fields"]["message"] == "monitor fallback event"
                    && r["fields"]["task_target"] == "ace_monitor"
            }),
            "INFO fallback event was dropped under warn,ace_monitor=info: {raw}"
        );
        assert!(
            !records
                .iter()
                .any(|r| r["target"] == crate::task_log::TARGET
                    && r["fields"]["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("plain stderr line"))),
            "plain stderr INFO line leaked under warn: {raw}"
        );
    }

    #[test]
    fn log_format_reads_env_and_falls_back_to_text() {
        assert_eq!(log_format_of(None), LogFormat::Text);
        assert_eq!(log_format_of(Some("")), LogFormat::Text);
        assert_eq!(log_format_of(Some("  ")), LogFormat::Text);
        assert_eq!(log_format_of(Some("text")), LogFormat::Text);
        assert_eq!(log_format_of(Some("TEXT")), LogFormat::Text);
        assert_eq!(log_format_of(Some("json")), LogFormat::Json);
        assert_eq!(log_format_of(Some(" JSON ")), LogFormat::Json);
        assert_eq!(log_format_of(Some("yaml")), LogFormat::Text);
    }

    /// A MakeWriter backed by an in-memory buffer for testing formatted log output.
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<std::sync::Mutex<Vec<u8>>>);

    struct BufWriter(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("buffer lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuf {
        type Writer = BufWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufWriter(self.0.clone())
        }
    }

    #[test]
    fn json_logs_carry_no_ansi_and_keep_span_and_event_fields() {
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry()
            .with(fmt_layer(LogFormat::Json, buf.clone()))
            .with(filter_of(Some("info"), "info"));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "pool.task",
                root = "00000000-0000-0000-0000-000000000001",
                module = "pdf_analyzer",
                observable = "file:sample.pdf",
                task = 42_i64,
            );
            let _entered = span.enter();
            tracing::warn!(
                attempt = 2_u64,
                retried = true,
                reason = "timeout",
                "task delayed"
            );
        });

        let raw = String::from_utf8(buf.0.lock().expect("lock").clone()).expect("utf8");
        assert!(!raw.contains('\x1b'), "ANSI escape in JSON log: {raw:?}");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 1, "expected one JSON line, got: {raw:?}");
        let record: serde_json::Value = serde_json::from_str(lines[0]).expect("valid JSON");
        assert_eq!(record["level"], "WARN");
        assert!(record["timestamp"].is_string());
        assert_eq!(record["fields"]["message"], "task delayed");
        assert_eq!(record["fields"]["attempt"], 2);
        assert_eq!(record["fields"]["retried"], true);
        assert_eq!(record["fields"]["reason"], "timeout");
        assert_eq!(record["span"]["name"], "pool.task");
        assert_eq!(
            record["span"]["root"],
            "00000000-0000-0000-0000-000000000001"
        );
        assert_eq!(record["span"]["module"], "pdf_analyzer");
        assert_eq!(record["span"]["observable"], "file:sample.pdf");
        assert_eq!(record["span"]["task"], 42);
        assert_eq!(record["spans"][0]["name"], "pool.task");
    }

    #[test]
    fn xray_id_generator_prefixes_unix_epoch_seconds() {
        let random = TraceId::from_hex("11111111222222223333333344444444").expect("trace id");
        let id = XRayIdGenerator::trace_id_at(0x65_72_80_90, random);
        assert_eq!(id.to_string(), "65728090222222223333333344444444");

        // Zero epoch with zero random still produces a valid non-zero trace id.
        let fallback = XRayIdGenerator::trace_id_at(0, TraceId::INVALID);
        assert_ne!(fallback, TraceId::INVALID);

        let generator = XRayIdGenerator::default();
        assert_ne!(generator.new_trace_id(), TraceId::INVALID);
        assert_ne!(generator.new_span_id(), SpanId::INVALID);
    }

    #[test]
    fn xray_propagator_round_trips_and_rejects_malformed_headers() {
        let trace_id = TraceId::from_hex("65728090abcdef0123456789abcdef01").expect("trace id");
        let span_id = SpanId::from_hex("0123456789abcdef").expect("span id");
        let sc = SpanContext::new(
            trace_id,
            span_id,
            TraceFlags::SAMPLED,
            false,
            TraceState::default(),
        );
        let cx = opentelemetry::Context::new().with_remote_span_context(sc);

        let mut carrier = MapCarrier::default();
        XRayPropagator.inject_context(&cx, &mut carrier);
        assert_eq!(
            carrier.0.get(XRAY_TRACE_HEADER).map(String::as_str),
            Some("Root=1-65728090-abcdef0123456789abcdef01;Parent=0123456789abcdef;Sampled=1")
        );

        let extracted = XRayPropagator.extract(&MapExtractor(&carrier.0));
        let extracted_span = extracted.span();
        let extracted_sc = extracted_span.span_context();
        assert_eq!(extracted_sc.trace_id(), trace_id);
        assert_eq!(extracted_sc.span_id(), span_id);
        assert!(extracted_sc.is_sampled());
        assert!(extracted_sc.is_remote());

        // SQS AWSTraceHeader with extra AWS fields and Sampled=0.
        let sqs_cx = extract_xray_header(
            "Root=1-65728090-abcdef0123456789abcdef01;Parent=0123456789abcdef;Sampled=0;Self=1-65728091-000000000000000000000001;Lineage=abc123:0",
        );
        let sqs_span = sqs_cx.span();
        let sqs_sc = sqs_span.span_context();
        assert_eq!(sqs_sc.trace_id(), trace_id);
        assert_eq!(sqs_sc.span_id(), span_id);
        assert!(!sqs_sc.is_sampled());

        // Invalid contexts inject nothing.
        let mut empty = MapCarrier::default();
        XRayPropagator.inject_context(&opentelemetry::Context::new(), &mut empty);
        assert!(empty.0.is_empty());

        // Malformed headers return an invalid context without panicking.
        for bad in [
            "",
            "Root=2-65728090-abcdef0123456789abcdef01;Parent=0123456789abcdef;Sampled=1",
            "Root=1-65728090-short;Parent=0123456789abcdef;Sampled=1",
            "Root=1-65728090-abcdef0123456789abcdef01;Sampled=1",
            "Root=1-00000000-000000000000000000000000;Parent=0123456789abcdef;Sampled=1",
            "Root=1-65728090-abcdef0123456789abcdef01;Parent=0000000000000000;Sampled=1",
            "Root=1-65728090-abcdef0123456789abcdef01;Parent=0123456789abcdef;Sampled=yes",
            "not-a-header",
        ] {
            let cx = extract_xray_header(bad);
            assert!(
                !cx.span().span_context().is_valid(),
                "expected invalid for {bad:?}"
            );
        }
    }

    /// Captures ended OpenTelemetry spans in memory for trace-linking tests.
    #[derive(Clone, Debug, Default)]
    struct MemoryProcessor(Arc<std::sync::Mutex<Vec<SpanData>>>);

    impl SpanProcessor for MemoryProcessor {
        fn on_start(&self, _span: &mut Span, _cx: &opentelemetry::Context) {}

        fn on_end(&self, span: SpanData) {
            self.0.lock().expect("spans lock").push(span);
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }

        fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    #[test]
    fn trace_metadata_links_worker_span_to_core_span() {
        let captured = MemoryProcessor::default();
        let provider = SdkTracerProvider::builder()
            .with_id_generator(XRayIdGenerator::default())
            .with_span_processor(captured.clone())
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ace-rs")));

        let metadata = tracing::subscriber::with_default(subscriber, || {
            let core_span = tracing::info_span!("core.enqueue", task = 7_i64);
            let _entered = core_span.enter();
            trace_metadata()
        });

        assert!(metadata.contains_key("traceparent"), "{metadata:?}");
        assert!(metadata.contains_key(XRAY_TRACE_HEADER), "{metadata:?}");

        // Worker with full metadata (both traceparent and x-amzn-trace-id).
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ace-rs")));
        tracing::subscriber::with_default(subscriber, || {
            let worker_span = tracing::info_span!("worker.task", task = 7_i64);
            assert!(set_parent_from_metadata(&worker_span, &metadata));
            let _entered = worker_span.enter();
        });

        // Worker with only SQS's AWSTraceHeader attribute.
        let mut sqs_only = BTreeMap::new();
        sqs_only.insert(
            SQS_XRAY_TRACE_ATTR.to_owned(),
            metadata[XRAY_TRACE_HEADER].clone(),
        );
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ace-rs")));
        tracing::subscriber::with_default(subscriber, || {
            let sqs_span = tracing::info_span!("worker.sqs_only", task = 7_i64);
            assert!(set_parent_from_metadata(&sqs_span, &sqs_only));
            let _entered = sqs_span.enter();
        });

        // Empty or malformed metadata returns false and does not attach a parent.
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ace-rs")));
        tracing::subscriber::with_default(subscriber, || {
            let orphan = tracing::info_span!("worker.orphan");
            assert!(!set_parent_from_metadata(&orphan, &BTreeMap::new()));
            let _entered = orphan.enter();
        });

        let spans = captured.0.lock().expect("spans lock");
        let find = |name: &str| {
            spans
                .iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("missing span {name}"))
        };
        let core = find("core.enqueue");
        let worker = find("worker.task");
        let sqs_worker = find("worker.sqs_only");
        let orphan = find("worker.orphan");

        assert_eq!(worker.span_context.trace_id(), core.span_context.trace_id());
        assert_eq!(worker.parent_span_id, core.span_context.span_id());
        assert_eq!(
            sqs_worker.span_context.trace_id(),
            core.span_context.trace_id()
        );
        assert_eq!(sqs_worker.parent_span_id, core.span_context.span_id());
        assert_ne!(orphan.span_context.trace_id(), core.span_context.trace_id());
    }

    #[test]
    fn otlp_traces_endpoint_avoids_doubling_path() {
        assert_eq!(
            otlp_traces_endpoint("http://collector:4318"),
            "http://collector:4318/v1/traces"
        );
        assert_eq!(
            otlp_traces_endpoint("http://collector:4318/"),
            "http://collector:4318/v1/traces"
        );
        assert_eq!(
            otlp_traces_endpoint("http://127.0.0.1:4318/v1/traces"),
            "http://127.0.0.1:4318/v1/traces"
        );
    }
}
