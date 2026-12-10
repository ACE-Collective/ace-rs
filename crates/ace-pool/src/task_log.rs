//! A parser's task process's log events, which reach the pool's log through its supervisor.
//!
//! A task process can't reach the collector and has no log of its own: what it writes on stderr is
//! all its supervisor sees of it. So it writes each event as one line of JSON there
//! (`TaskLogLayer`, installed by `crate::telemetry::init_task_process`), and the supervisor logs
//! each such line again at the event's level and under its own target, with its own fields kept as
//! separate tracing fields and the leased task's identifiers (`root`, `task`, `module`,
//! `observable`) in place of any the process claimed (`StderrLines`). A WARN a module logs in a
//! task process is a WARN under that module's target in the pool's log, filtered by `ACE_RS_LOG`
//! and searchable by its fields just like a lookup's, including `ace_monitor` records
//! (`ace_sdk::monitor`).
//!
//! The rest of stderr is what it was: the `contained:` line, a setup failure, a panic's message, a
//! line a module or a library prints. The supervisor logs each at INFO as before and builds a failed
//! task's reason from its end, which log lines don't reach.
//!
//! What a task process writes is bounded on the supervisor's side, since the process may be a
//! hostile file's: a line is cut at `MAX_LINE` bytes, the pool logs at most `LOG_BUDGET` bytes of
//! one task's stderr and says how many lines it left out, only the last `TAIL_BYTES` of the lines
//! that aren't log events are kept for the task's reason, and the dynamically interned callsites
//! used for target and field relay are capped per task and across the supervisor, falling back to
//! `FALLBACK_TARGET` when exceeded. The events carry no time: the supervisor reads them as they are
//! written and its own record has the time.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::sync::{Mutex, OnceLock, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::Context;

/// The target for plain stderr lines and relay diagnostics emitted by this module.
pub const TARGET: &str = "ace_pool::task_log";

/// The dedicated target the supervisor uses when a task process's event falls back from dynamic
/// callsite relay (invalid target or field name, too many fields, or callsite cap exceeded).
/// Keeping this separate from `TARGET` lets `telemetry::filter_of` pass fallback events under
/// target-scoped `ACE_RS_LOG` filters without passing plain `task process: ...` INFO lines.
pub const FALLBACK_TARGET: &str = "ace_pool::task_log::fallback";

/// Maximum byte length of a relayed event's target to intern as its own callsite.
const MAX_TARGET_LEN: usize = 256;

/// Maximum byte length of a relayed event's field name to intern as its own callsite.
const MAX_FIELD_NAME_LEN: usize = 128;

/// Maximum number of event fields (excluding the message and task identifiers) to intern directly.
const MAX_FIELDS: usize = 64;

/// Maximum number of previously unseen callsites a single task process may intern.
const MAX_NEW_CALLSITES_PER_TASK: usize = 64;

/// Maximum interned bytes of previously unseen callsites a single task process may allocate.
const MAX_NEW_INTERNED_BYTES_PER_TASK: usize = 32 * 1024;

/// Maximum number of distinct relayed callsites interned over the lifetime of a supervisor process.
const MAX_CALLSITES: usize = 4096;

/// Maximum total bytes of interned strings and callsite metadata over a supervisor's lifetime.
const MAX_INTERNED_BYTES: usize = 512 * 1024;

/// Field names owned by the supervisor (or carried separately as `TaskLog::message`): any values
/// the task process writes under these names are ignored in favor of the supervisor's own.
const RESERVED_FIELDS: [&str; 5] = ["message", "root", "task", "module", "observable"];

/// The longest line of a task process's stderr the supervisor reads whole; the rest of a longer
/// line is dropped.
pub const MAX_LINE: usize = 16 * 1024;

/// The most of one task process's stderr the supervisor logs. Lines past it are counted, not
/// logged, so a task that logs in a loop costs the pool's log a bounded amount.
pub const LOG_BUDGET: usize = 1024 * 1024;

/// How much of the end of a task process's stderr, less its log events, the supervisor keeps for
/// the task's reason when it fails.
pub const TAIL_BYTES: usize = 64 * 1024;

/// How every log event's line starts, which is how the supervisor tells one from the rest of
/// stderr: `serde_json` writes the one key of `Line` first and with no space.
const PREFIX: &str = "{\"task_log\":";

/// One event of a task process, as its line on stderr holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLog {
    /// tracing's name for the level, such as `WARN`.
    pub level: String,
    /// The event's target, usually the module path of the code that logged it.
    pub target: String,
    pub message: String,
    /// The event's other fields: numbers and booleans as JSON's, anything else as its text.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub fields: Map<String, Value>,
}

/// A line of stderr that holds a log event.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line {
    task_log: TaskLog,
}

impl TaskLog {
    /// The event a line of stderr holds, None for a line that isn't a log event, or why a line
    /// that starts as one doesn't read.
    pub fn parse(line: &str) -> Option<Result<TaskLog, String>> {
        if !line.starts_with(PREFIX) {
            return None;
        }
        Some(
            serde_json::from_str::<Line>(line)
                .map(|line| line.task_log)
                .map_err(|e| e.to_string()),
        )
    }

    /// The event as its line, newline included.
    pub fn to_line(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut bytes = serde_json::to_vec(&Line {
            task_log: self.clone(),
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// The layer that writes each event as its line to `writer`: stderr in a task process.
pub struct TaskLogLayer<W> {
    writer: W,
}

impl<W> TaskLogLayer<W> {
    pub fn new(writer: W) -> Self {
        TaskLogLayer { writer }
    }
}

impl<S, W> Layer<S> for TaskLogLayer<W>
where
    S: Subscriber,
    W: for<'w> MakeWriter<'w> + 'static,
{
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let metadata = event.metadata();
        let log = TaskLog {
            level: metadata.level().to_string(),
            target: metadata.target().to_owned(),
            message: fields.message,
            fields: fields.fields,
        };
        let line = match log.to_line() {
            Ok(line) => line,
            // the fields are JSON values already, so this isn't expected; the line says which
            // event, and reaches the pool's log as a line that isn't one
            Err(e) => format!("a log event didn't serialize ({e}): {}\n", log.message).into_bytes(),
        };
        // one write a line, so lines don't interleave; a failed write to stderr has nowhere to
        // be reported
        self.writer.make_writer().write_all(&line).ok();
    }
}

/// An event's message and fields.
#[derive(Default)]
struct Fields {
    message: String,
    fields: Map<String, Value>,
}

impl Fields {
    fn put(&mut self, field: &Field, value: Value) {
        if field.name() == "message" {
            self.message = match value {
                Value::String(text) => text,
                other => other.to_string(),
            };
        } else {
            self.fields.insert(field.name().to_owned(), value);
        }
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.put(field, Value::String(format!("{value:?}")));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, Value::String(value.to_owned()));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, value.into());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, value.into());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, value.into());
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        // JSON has no NaN or infinity
        let value = serde_json::Number::from_f64(value)
            .map_or_else(|| Value::String(value.to_string()), Value::Number);
        self.put(field, value);
    }

    /// An error with its chain of sources, as `{e:#}` writes an anyhow error.
    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        let mut text = value.to_string();
        let mut source = value.source();
        while let Some(cause) = source {
            text.push_str(": ");
            text.push_str(&cause.to_string());
            source = cause.source();
        }
        self.put(field, Value::String(text));
    }
}

/// The leased task a task process runs, as the supervisor knows it: what every relayed event
/// carries in place of any `root`, `task`, `module`, or `observable` fields the process wrote,
/// since the process may be a hostile file's.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskIdentity {
    /// The queue's id of the task.
    pub id: i64,
    pub root: String,
    /// The task's component: the module's name, or a named instance's, as a lookup's context
    /// carries it (`ace_sdk::TaskContext::with_component`).
    pub module: String,
    /// The observable as the module's context shows it (`ace_sdk::Observable`'s `Display`).
    pub observable: String,
}

impl TaskIdentity {
    /// The identity of `task`, whose input file, for a file task, is at `input`.
    pub fn of(task: &ace_sdk::wire::LeasedTask, input: Option<&std::path::Path>) -> Self {
        TaskIdentity {
            id: task.id,
            root: task.root.to_string(),
            module: task.module.clone(),
            observable: task.observable.to_observable(input).to_string(),
        }
    }
}

struct RelayCallsite {
    meta: OnceLock<tracing::Metadata<'static>>,
}

impl tracing::Callsite for RelayCallsite {
    fn set_interest(&self, _: tracing::subscriber::Interest) {}

    fn metadata(&self) -> &tracing::Metadata<'_> {
        self.meta
            .get()
            .expect("relayed callsite metadata is initialized on creation")
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct CallsiteKey {
    level: tracing::Level,
    target: &'static str,
    fields: Box<[&'static str]>,
}

struct CallsiteCache {
    strings: HashSet<&'static str>,
    callsites: HashMap<CallsiteKey, &'static tracing::Metadata<'static>>,
    interned_bytes: usize,
    max_callsites: usize,
    max_bytes: usize,
    warned_full: bool,
}

struct TaskCallsiteBudget {
    callsites: usize,
    bytes: usize,
}

impl TaskCallsiteBudget {
    fn new() -> Self {
        TaskCallsiteBudget {
            callsites: MAX_NEW_CALLSITES_PER_TASK,
            bytes: MAX_NEW_INTERNED_BYTES_PER_TASK,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum FallbackInfo {
    PerTask { reason: &'static str },
    Global { reason: &'static str, first: bool },
}

enum CacheLookup {
    Meta(&'static tracing::Metadata<'static>),
    Full(FallbackInfo),
}

impl CallsiteCache {
    fn new(max_callsites: usize, max_bytes: usize) -> Self {
        let mut strings = HashSet::new();
        for name in RESERVED_FIELDS {
            strings.insert(name);
        }
        CallsiteCache {
            strings,
            callsites: HashMap::new(),
            interned_bytes: 0,
            max_callsites,
            max_bytes,
            warned_full: false,
        }
    }

    fn intern(&mut self, value: &str) -> &'static str {
        if let Some(&existing) = self.strings.get(value) {
            return existing;
        }
        let leaked: &'static str = Box::leak(value.to_owned().into_boxed_str());
        self.strings.insert(leaked);
        self.interned_bytes += leaked.len();
        leaked
    }

    fn get_or_insert(
        &mut self,
        level: tracing::Level,
        target: &str,
        field_names: &[&str],
        task_budget: Option<&mut TaskCallsiteBudget>,
    ) -> CacheLookup {
        // Fast path: if every string is already interned, look up without leaking anything.
        if let Some(&target_static) = self.strings.get(target) {
            let mut resolved = Vec::with_capacity(field_names.len());
            let mut all_known = true;
            for &name in field_names {
                if let Some(&name_static) = self.strings.get(name) {
                    resolved.push(name_static);
                } else {
                    all_known = false;
                    break;
                }
            }
            if all_known {
                let key = CallsiteKey {
                    level,
                    target: target_static,
                    fields: resolved.into_boxed_slice(),
                };
                if let Some(&meta) = self.callsites.get(&key) {
                    return CacheLookup::Meta(meta);
                }
            }
        }

        // Cache miss: enforce per-task caps before global caps so one hostile task cannot
        // exhaust the supervisor's global budget or trip its global-full warning.
        if let Some(budget) = task_budget.as_deref()
            && budget.callsites == 0
        {
            return CacheLookup::Full(FallbackInfo::PerTask {
                reason: "per-task callsite limit reached",
            });
        }
        let field_slice_bytes = std::mem::size_of_val::<[&str]>(field_names);
        let mut needed_bytes = std::mem::size_of::<RelayCallsite>()
            .saturating_add(field_slice_bytes.saturating_mul(2));
        if !self.strings.contains(target) {
            needed_bytes = needed_bytes.saturating_add(target.len());
        }
        for &name in field_names {
            if name != target && !self.strings.contains(name) {
                needed_bytes = needed_bytes.saturating_add(name.len());
            }
        }
        if let Some(budget) = task_budget.as_deref()
            && needed_bytes > budget.bytes
        {
            return CacheLookup::Full(FallbackInfo::PerTask {
                reason: "per-task callsite byte limit reached",
            });
        }
        if self.callsites.len() >= self.max_callsites {
            let first = !std::mem::replace(&mut self.warned_full, true);
            return CacheLookup::Full(FallbackInfo::Global {
                reason: "global callsite count limit reached",
                first,
            });
        }
        if self.interned_bytes.saturating_add(needed_bytes) > self.max_bytes {
            let first = !std::mem::replace(&mut self.warned_full, true);
            return CacheLookup::Full(FallbackInfo::Global {
                reason: "global callsite byte limit reached",
                first,
            });
        }

        let target_static = self.intern(target);
        let interned_fields: Vec<&'static str> =
            field_names.iter().map(|name| self.intern(name)).collect();
        let key_fields = interned_fields.clone().into_boxed_slice();
        let leaked_fields: &'static [&'static str] = Box::leak(interned_fields.into_boxed_slice());
        self.interned_bytes +=
            std::mem::size_of_val(leaked_fields) * 2 + std::mem::size_of::<RelayCallsite>();

        let callsite: &'static RelayCallsite = Box::leak(Box::new(RelayCallsite {
            meta: OnceLock::new(),
        }));
        let meta = tracing::Metadata::new(
            "relayed task event",
            target_static,
            level,
            None,
            None,
            None,
            tracing::field::FieldSet::new(leaked_fields, tracing::callsite::Identifier(callsite)),
            tracing::metadata::Kind::EVENT,
        );
        let meta_ref: &'static tracing::Metadata<'static> = callsite.meta.get_or_init(|| meta);
        self.callsites.insert(
            CallsiteKey {
                level,
                target: target_static,
                fields: key_fields,
            },
            meta_ref,
        );
        if let Some(budget) = task_budget {
            budget.callsites -= 1;
            budget.bytes = budget.bytes.saturating_sub(needed_bytes);
        }
        CacheLookup::Meta(meta_ref)
    }
}

fn global_cache() -> &'static Mutex<CallsiteCache> {
    static CACHE: OnceLock<Mutex<CallsiteCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(CallsiteCache::new(MAX_CALLSITES, MAX_INTERNED_BYTES)))
}

enum StoredValue<'a> {
    Str(&'a str),
    Display(tracing::field::DisplayValue<&'a str>),
    I64(i64),
    U64(u64),
    F64(f64),
    Bool(bool),
    OwnedDisplay(tracing::field::DisplayValue<String>),
}

impl<'a> StoredValue<'a> {
    fn from_json(value: &'a Value) -> Self {
        match value {
            Value::String(s) => StoredValue::Str(s.as_str()),
            Value::Bool(b) => StoredValue::Bool(*b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    StoredValue::I64(i)
                } else if let Some(u) = n.as_u64() {
                    StoredValue::U64(u)
                } else if let Some(f) = n.as_f64() {
                    StoredValue::F64(f)
                } else {
                    StoredValue::OwnedDisplay(tracing::field::display(n.to_string()))
                }
            }
            other => StoredValue::OwnedDisplay(tracing::field::display(other.to_string())),
        }
    }

    fn as_value(&self) -> &dyn tracing::field::Value {
        match self {
            StoredValue::Str(s) => s,
            StoredValue::Display(d) => d,
            StoredValue::I64(i) => i,
            StoredValue::U64(u) => u,
            StoredValue::F64(f) => f,
            StoredValue::Bool(b) => b,
            StoredValue::OwnedDisplay(d) => d,
        }
    }
}

fn parse_level(level: &str) -> Result<tracing::Level, String> {
    match level {
        "ERROR" => Ok(tracing::Level::ERROR),
        "WARN" => Ok(tracing::Level::WARN),
        "INFO" => Ok(tracing::Level::INFO),
        "DEBUG" => Ok(tracing::Level::DEBUG),
        "TRACE" => Ok(tracing::Level::TRACE),
        other => Err(format!("no level {other:?}")),
    }
}

fn valid_ident(s: &str, max_len: usize) -> bool {
    !s.is_empty() && s.len() <= max_len && !s.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Checks whether the current subscriber enables an event at `level` for `target` without
/// interning or allocating a callsite.
fn is_target_enabled(level: tracing::Level, target: &str) -> bool {
    if level > tracing::level_filters::LevelFilter::current() {
        return false;
    }
    struct ProbeCallsite;
    impl tracing::Callsite for ProbeCallsite {
        fn set_interest(&self, _: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            &PROBE_META
        }
    }
    static PROBE: ProbeCallsite = ProbeCallsite;
    static PROBE_META: tracing::Metadata<'static> = tracing::Metadata::new(
        "relayed task event probe",
        TARGET,
        tracing::Level::TRACE,
        None,
        None,
        None,
        tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&PROBE)),
        tracing::metadata::Kind::EVENT,
    );
    let probe = tracing::Metadata::new(
        "relayed task event",
        target,
        level,
        None,
        None,
        None,
        tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&PROBE)),
        tracing::metadata::Kind::EVENT,
    );
    tracing::dispatcher::get_default(|dispatch| dispatch.enabled(&probe))
}

fn dispatch_event(meta: &'static tracing::Metadata<'static>, stored: &[StoredValue<'_>]) {
    tracing::dispatcher::get_default(|dispatch| {
        if dispatch.enabled(meta) {
            let values: Vec<Option<&dyn tracing::field::Value>> =
                stored.iter().map(|v| Some(v.as_value())).collect();
            let value_set = meta.fields().value_set_all(&values);
            dispatch.event(&Event::new(meta, &value_set));
        }
    });
}

fn relay_fallback(
    level: tracing::Level,
    task: &TaskIdentity,
    log: &TaskLog,
    user_fields: &[(&str, &Value)],
) {
    let mut sanitized = Map::with_capacity(user_fields.len());
    for &(k, v) in user_fields {
        sanitized.insert(k.to_owned(), v.clone());
    }
    let fields = Value::Object(sanitized);
    let (target, message) = (log.target.as_str(), log.message.as_str());
    let (root, id, module, observable) = (
        task.root.as_str(),
        task.id,
        task.module.as_str(),
        task.observable.as_str(),
    );
    macro_rules! emit {
        ($macro:ident) => {
            tracing::$macro!(
                target: FALLBACK_TARGET,
                task_target = target,
                fields = %fields,
                root = %root,
                task = id,
                module = %module,
                observable = %observable,
                "{message}"
            )
        };
    }
    match level {
        tracing::Level::ERROR => emit!(error),
        tracing::Level::WARN => emit!(warn),
        tracing::Level::INFO => emit!(info),
        tracing::Level::DEBUG => emit!(debug),
        tracing::Level::TRACE => emit!(trace),
    }
}

fn warn_fallback(task: &TaskIdentity, info: FallbackInfo, warned_per_task: Option<&mut bool>) {
    match info {
        FallbackInfo::Global {
            reason,
            first: true,
        } => {
            tracing::warn!(
                root = %task.root,
                task = task.id,
                module = %task.module,
                observable = %task.observable,
                reason,
                max_callsites = MAX_CALLSITES,
                max_interned_bytes = MAX_INTERNED_BYTES,
                "relayed task event fell back to {FALLBACK_TARGET}"
            );
        }
        FallbackInfo::Global {
            reason,
            first: false,
        } => {
            tracing::debug!(
                root = %task.root,
                task = task.id,
                module = %task.module,
                observable = %task.observable,
                reason,
                "relayed task event fell back to {FALLBACK_TARGET}"
            );
        }
        FallbackInfo::PerTask { reason } => {
            if let Some(warned) = warned_per_task
                && !*warned
            {
                *warned = true;
                tracing::warn!(
                    root = %task.root,
                    task = task.id,
                    module = %task.module,
                    observable = %task.observable,
                    reason,
                    "relayed task event fell back to {FALLBACK_TARGET}"
                );
            }
        }
    }
}

fn relay_with_cache(
    cache: &Mutex<CallsiteCache>,
    task: &TaskIdentity,
    log: &TaskLog,
    task_budget: Option<&mut TaskCallsiteBudget>,
) -> Result<Option<FallbackInfo>, String> {
    let level = parse_level(&log.level)?;
    if !is_target_enabled(level, &log.target) {
        return Ok(None);
    }
    let mut user_fields: Vec<(&str, &Value)> = log
        .fields
        .iter()
        .filter(|(k, _)| !RESERVED_FIELDS.contains(&k.as_str()))
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    // Canonical order so callsite keys don't depend on serde_json's preserve_order feature.
    user_fields.sort_unstable_by_key(|(k, _)| *k);

    let validation_failure = if !valid_ident(&log.target, MAX_TARGET_LEN) {
        Some("invalid target")
    } else if user_fields.len() > MAX_FIELDS {
        Some("too many fields")
    } else if user_fields
        .iter()
        .any(|(k, _)| !valid_ident(k, MAX_FIELD_NAME_LEN))
    {
        Some("invalid field name")
    } else {
        None
    };

    if let Some(reason) = validation_failure {
        relay_fallback(level, task, log, &user_fields);
        return Ok(Some(FallbackInfo::PerTask { reason }));
    }

    let has_message = !log.message.is_empty();
    let mut field_names: Vec<&str> =
        Vec::with_capacity(usize::from(has_message) + user_fields.len() + 4);
    let mut stored: Vec<StoredValue<'_>> = Vec::with_capacity(field_names.capacity());
    if has_message {
        field_names.push("message");
        stored.push(StoredValue::Str(log.message.as_str()));
    }
    for &(k, v) in &user_fields {
        field_names.push(k);
        stored.push(StoredValue::from_json(v));
    }
    field_names.extend_from_slice(&["root", "task", "module", "observable"]);
    stored.push(StoredValue::Display(tracing::field::display(
        task.root.as_str(),
    )));
    stored.push(StoredValue::I64(task.id));
    stored.push(StoredValue::Display(tracing::field::display(
        task.module.as_str(),
    )));
    stored.push(StoredValue::Display(tracing::field::display(
        task.observable.as_str(),
    )));

    // Release the cache lock before dispatching to tracing subscribers.
    let lookup = {
        let mut guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get_or_insert(level, &log.target, &field_names, task_budget)
    };
    match lookup {
        CacheLookup::Meta(meta) => {
            dispatch_event(meta, &stored);
            Ok(None)
        }
        CacheLookup::Full(info) => {
            relay_fallback(level, task, log, &user_fields);
            Ok(Some(info))
        }
    }
}

fn relay_in(
    cache: &Mutex<CallsiteCache>,
    task: &TaskIdentity,
    log: &TaskLog,
) -> Result<(), String> {
    if let Some(info) = relay_with_cache(cache, task, log, None)? {
        warn_fallback(task, info, None);
    }
    Ok(())
}

/// Logs `log`, an event of `task`'s process, at its own level and under its own target with its
/// own fields and the leased task's identifiers in place of any the process claimed, or says why
/// it can't.
pub fn relay(task: &TaskIdentity, log: &TaskLog) -> Result<(), String> {
    relay_in(global_cache(), task, log)
}

/// The supervisor's reader of one task process's stderr: it splits what the process writes into
/// lines as it comes, relays each log event, logs each other line at INFO as `task process: ...`,
/// and keeps the end of the other lines for the task's reason.
pub struct StderrLines {
    task: TaskIdentity,
    /// The line being read, at most `MAX_LINE` bytes of it.
    pending: Vec<u8>,
    /// Whether the line being read ran past `MAX_LINE`.
    cut: bool,
    /// How much of stderr has been logged.
    logged: usize,
    /// The lines left out of the log once `LOG_BUDGET` was spent, and the lines cut.
    unlogged: usize,
    cut_lines: usize,
    /// Remaining per-task callsite count and byte budget before falling back.
    callsite_budget: TaskCallsiteBudget,
    /// Whether this task has already logged a WARN for falling back to `TARGET`.
    warned_fallback: bool,
    /// The last lines that aren't log events, at most `TAIL_BYTES` of them.
    tail: VecDeque<String>,
    tail_bytes: usize,
    #[cfg(test)]
    cache: Option<std::sync::Arc<Mutex<CallsiteCache>>>,
}

impl StderrLines {
    pub fn new(task: TaskIdentity) -> Self {
        StderrLines {
            task,
            pending: Vec::new(),
            cut: false,
            logged: 0,
            unlogged: 0,
            cut_lines: 0,
            callsite_budget: TaskCallsiteBudget::new(),
            warned_fallback: false,
            tail: VecDeque::new(),
            tail_bytes: 0,
            #[cfg(test)]
            cache: None,
        }
    }

    #[cfg(test)]
    fn with_cache(task: TaskIdentity, cache: std::sync::Arc<Mutex<CallsiteCache>>) -> Self {
        StderrLines {
            cache: Some(cache),
            ..Self::new(task)
        }
    }

    /// Reads the next bytes the process wrote.
    pub fn push(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let (part, ended) = match bytes.iter().position(|&b| b == b'\n') {
                Some(at) => (&bytes[..at], true),
                None => (bytes, false),
            };
            let room = MAX_LINE.saturating_sub(self.pending.len());
            if part.len() > room {
                self.cut = true;
            }
            self.pending
                .extend_from_slice(&part[..part.len().min(room)]);
            bytes = &bytes[part.len()..];
            if ended {
                bytes = &bytes[1..];
                self.end_line();
            }
        }
    }

    /// Reads the last line, which may have had no newline, logs how many lines were left out, and
    /// returns the end of stderr less its log events, for `crate::supervisor::end_of`.
    pub fn finish(mut self) -> String {
        if !self.pending.is_empty() || self.cut {
            self.end_line();
        }
        if self.unlogged > 0 || self.cut_lines > 0 {
            tracing::warn!(
                task = self.task.id,
                unlogged_lines = self.unlogged,
                cut_lines = self.cut_lines,
                log_budget = LOG_BUDGET,
                max_line = MAX_LINE,
                "the task process wrote more on stderr than the pool logs of a task"
            );
        }
        Vec::from(self.tail).join("\n")
    }

    fn end_line(&mut self) {
        let bytes = std::mem::take(&mut self.pending);
        if std::mem::take(&mut self.cut) {
            self.cut_lines += 1;
        }
        let line = String::from_utf8_lossy(&bytes);
        let event = TaskLog::parse(&line);
        if event.is_none() {
            self.keep(&line);
        }
        if self.logged + line.len() > LOG_BUDGET {
            self.unlogged += 1;
            return;
        }
        self.logged += line.len();
        let task = self.task.id;
        match event {
            None => tracing::info!(task, "task process: {line}"),
            Some(Ok(log)) => {
                #[cfg(test)]
                let cache: &Mutex<CallsiteCache> = match self.cache.as_deref() {
                    Some(cache) => cache,
                    None => global_cache(),
                };
                #[cfg(not(test))]
                let cache = global_cache();
                match relay_with_cache(cache, &self.task, &log, Some(&mut self.callsite_budget)) {
                    Ok(None) => {}
                    Ok(Some(info)) => {
                        warn_fallback(&self.task, info, Some(&mut self.warned_fallback));
                    }
                    Err(why) => {
                        tracing::warn!(
                            task,
                            "a log line of the task process doesn't read ({why}): {line}"
                        );
                    }
                }
            }
            Some(Err(why)) => {
                tracing::warn!(
                    task,
                    "a log line of the task process doesn't read ({why}): {line}"
                )
            }
        }
    }

    fn keep(&mut self, line: &str) {
        self.tail_bytes += line.len();
        self.tail.push_back(line.to_owned());
        while self.tail_bytes > TAIL_BYTES
            && let Some(first) = self.tail.pop_front()
        {
            self.tail_bytes -= first.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    const ROOT: &str = "0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b";

    /// The leased task `id`, as the supervisor knows it.
    fn identity(id: i64) -> TaskIdentity {
        TaskIdentity {
            id,
            root: ROOT.to_owned(),
            module: "example_line_counter_eu".to_owned(),
            observable: "file:evil.zip.extracted/notes.txt".to_owned(),
        }
    }

    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("the buffer").clone()).expect("UTF-8")
        }
    }

    #[derive(Debug, thiserror::Error)]
    #[error("the copy doesn't load")]
    struct Outer(#[source] std::io::Error);

    /// A task process writes each event as one line of JSON, with its level, target and message, and
    /// its fields as JSON values: numbers as numbers, an error with its sources.
    #[test]
    fn a_task_process_writes_each_event_as_a_line_of_json() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber =
            tracing_subscriber::registry().with(TaskLogLayer::new(move || writer.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let error = Outer(std::io::Error::other("no space left"));
            tracing::warn!(
                path = "/rulesets/aa",
                count = 3,
                ratio = 0.5,
                cut = true,
                error = &error as &dyn std::error::Error,
                "the copy of {} doesn't load",
                "aa"
            );
            tracing::info!("a second line");
        });
        let text = buffer.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let log = TaskLog::parse(lines[0])
            .expect("a log line")
            .expect("reads");
        assert_eq!(log.level, "WARN");
        assert_eq!(log.target, module_path!());
        assert_eq!(log.message, "the copy of aa doesn't load");
        assert_eq!(
            Value::Object(log.fields),
            serde_json::json!({
                "path": "/rulesets/aa",
                "count": 3,
                "ratio": 0.5,
                "cut": true,
                "error": "the copy doesn't load: no space left",
            })
        );
        let second = TaskLog::parse(lines[1])
            .expect("a log line")
            .expect("reads");
        assert_eq!((second.level.as_str(), second.fields.len()), ("INFO", 0));
    }

    fn warning() -> TaskLog {
        TaskLog {
            level: "WARN".to_owned(),
            target: "ace_mod_yara".to_owned(),
            message: "the pool's native copy doesn't load".to_owned(),
            // in the order of their names, which is the order they're written whether or not
            // serde_json keeps insertion order
            fields: serde_json::json!({"count": 3, "key": "aa"})
                .as_object()
                .cloned()
                .expect("an object"),
        }
    }

    fn line_of(log: &TaskLog) -> Vec<u8> {
        log.to_line().expect("serializes")
    }

    /// The supervisor logs a task's event at its own level and under its own target, with its
    /// fields as separate tracing fields, the leased task's identifiers, and its message as the
    /// message.
    #[test]
    fn the_supervisor_logs_a_task_s_event_at_its_level_with_its_fields() {
        let ((), log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::new(identity(41));
            lines.push(&line_of(&warning()));
            assert_eq!(lines.finish(), "", "an event isn't kept for the reason");
        });
        let record = log.lines().next().expect("a record");
        for wanted in [
            "WARN",
            "ace_mod_yara:",
            "the pool's native copy doesn't load",
            "count=3",
            "key=\"aa\"",
            &format!("root={ROOT}"),
            "task=41",
            "module=example_line_counter_eu",
            "observable=file:evil.zip.extracted/notes.txt",
        ] {
            assert!(record.contains(wanted), "{wanted} in {log}");
        }
        assert!(!record.contains(TARGET), "unexpected fallback in {log}");
        assert!(!record.contains("task_target="), "{log}");
        assert_eq!(log.lines().count(), 1, "{log}");
        for level in ["ERROR", "INFO", "DEBUG", "TRACE"] {
            let event = TaskLog {
                level: level.to_owned(),
                ..warning()
            };
            let ((), log) =
                ace_testkit::capture_logs(|| assert_eq!(relay(&identity(7), &event), Ok(())));
            assert!(log.contains(level), "{level}: {log}");
            assert!(log.contains("ace_mod_yara:"), "{level}: {log}");
        }
    }

    /// The identity the supervisor gives a file task of a named instance: the lease's id and root, the
    /// instance's name, and the observable as the module's context shows it, by the file's path in
    /// the alert, since the task process builds its context from the same lease and input.
    #[test]
    fn a_task_s_identity_is_the_lease_s() {
        use ace_sdk::wire::{LeasedTask, TaskFile, TaskObservable};
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let task = LeasedTask {
            id: 41,
            root: uuid::Uuid::parse_str(ROOT).expect("a uuid"),
            module: "example_line_counter_eu".to_owned(),
            attempts: 1,
            lease_expires_at: chrono::Utc::now(),
            lease_seconds: 1.0,
            observable: TaskObservable {
                kind: ace_results::ObservableKind::File,
                value: sha256.to_owned(),
                time: None,
                directives: Vec::new(),
                file: Some(TaskFile {
                    path: ace_results::AlertPath::new("evil.zip.extracted/notes.txt")
                        .expect("a path"),
                    sha256: sha256.parse().expect("a sha256"),
                    size: 8,
                    facts: None,
                    role: None,
                    yara_meta: Vec::new(),
                    download: None,
                }),
                redirection: None,
                relationships: Vec::new(),
            },
            delayed: None,
            input_hashes: Vec::new(),
            carrying_email: None,
            emails_pending: false,
            yara_rules_below: Vec::new(),
            lists: Vec::new(),
            dependency_results: Default::default(),
            dependency_errors: Default::default(),
            observables_below: Vec::new(),
            added_by: Vec::new(),
            related_tags: Vec::new(),
            tree: None,
            scan: None,
            gate: Default::default(),
            at_root: false,
            event_time: None,
            report_token: None,
        };
        let input = std::path::Path::new("/tmp/task/input");
        assert_eq!(TaskIdentity::of(&task, Some(input)), identity(41));
    }

    /// A module's monitor record in a task process (`TaskContext::monitor`) reaches the pool's log
    /// through the same generic relay as any other event: under `ace_monitor`, with ace3's message,
    /// its path, value and identifiers as separate fields. The identifiers are the leased task's,
    /// though the process claims another root, task, component and observable.
    #[test]
    fn a_task_s_monitor_record_is_relayed_with_the_leased_task_s_identifiers() {
        use ace_sdk::example::{LineCounter, LineCounterSettings};
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber =
            tracing_subscriber::registry().with(TaskLogLayer::new(move || writer.clone()));
        let forged = uuid::Uuid::parse_str("ffffffff-0000-4000-8000-000000000000").expect("a uuid");
        let ctx = ace_sdk::TaskContext::new::<LineCounter>(
            forged,
            ace_sdk::Observable::new(ace_results::ObservableKind::Fqdn, "example.com"),
            std::sync::Arc::new(LineCounterSettings::default()),
        )
        .with_task_id(5)
        .with_component("someone_else");
        tracing::subscriber::with_default(subscriber, || {
            ctx.monitor("example.gave_up", serde_json::json!({"tries": 3}));
        });
        let ((), log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::new(identity(41));
            lines.push(buffer.text().as_bytes());
            assert_eq!(lines.finish(), "", "a record isn't kept for the reason");
        });
        let records: Vec<&str> = log
            .lines()
            .map(|line| line.find("INFO ").map_or(line, |at| &line[at..]))
            .collect();
        assert_eq!(
            records,
            [
                "INFO ace_monitor: MONITOR (example.gave_up): {\"tries\":3} \
                 path=\"example.gave_up\" value=\"{\\\"tries\\\":3}\" \
                 root=0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b task=41 module=example_line_counter_eu \
                 observable=file:evil.zip.extracted/notes.txt"
            ]
        );

        // In JSON log output, the relayed monitor record matches a lookup's fields and types.
        let json_buf = Buffer::default();
        let json_writer = json_buf.clone();
        let json_sub = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(move || json_writer.clone()),
        );
        tracing::subscriber::with_default(json_sub, || {
            let mut lines = StderrLines::new(identity(41));
            lines.push(buffer.text().as_bytes());
            assert_eq!(lines.finish(), "");
        });
        let parsed: Value =
            serde_json::from_str(json_buf.text().trim()).expect("valid JSON log line");
        assert_eq!(parsed["level"], "INFO");
        assert_eq!(parsed["target"], "ace_monitor");
        assert_eq!(
            parsed["fields"],
            serde_json::json!({
                "message": "MONITOR (example.gave_up): {\"tries\":3}",
                "path": "example.gave_up",
                "value": "{\"tries\":3}",
                "root": ROOT,
                "task": 41,
                "module": "example_line_counter_eu",
                "observable": "file:evil.zip.extracted/notes.txt",
            })
        );
    }

    /// A line that isn't a log event is logged and kept as before: `task process: ...` at INFO, and in
    /// the tail the task's reason is made from. A line that starts as an event but doesn't read is
    /// logged as such at WARN, and kept out of the tail.
    #[test]
    fn other_lines_are_logged_and_kept_as_they_were() {
        let mut stderr = Vec::new();
        stderr.extend_from_slice(b"contained: Contained { landlock: true }\n");
        stderr.extend_from_slice(&line_of(&warning()));
        stderr.extend_from_slice(b"{\"task_log\":{\"level\":\"LOUD\"}}\n");
        stderr.extend_from_slice(b"{\"not\":\"a log event\"}\n");
        stderr.extend_from_slice(b"setup failed: the output directory");
        let mut tail = String::new();
        let ((), log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::new(identity(41));
            // in pieces, as a pipe hands them over
            for piece in stderr.chunks(7) {
                lines.push(piece);
            }
            tail = lines.finish();
        });
        assert_eq!(
            tail,
            "contained: Contained { landlock: true }\n{\"not\":\"a log event\"}\nsetup failed: the output directory"
        );
        let records: Vec<&str> = log.lines().collect();
        assert_eq!(records.len(), 5, "{log}");
        assert!(
            records[0].contains("INFO")
                && records[0].contains("task=41")
                && records[0].contains("task process: contained: Contained { landlock: true }"),
            "{log}"
        );
        assert!(
            records[1].contains("WARN") && records[1].contains("ace_mod_yara:"),
            "{log}"
        );
        assert!(
            records[2].contains("WARN") && records[2].contains("doesn't read"),
            "{log}"
        );
        assert!(records[3].contains("task process: {\"not\""), "{log}");
        assert!(
            records[4].contains("task process: setup failed: the output directory"),
            "{log}"
        );
    }

    /// A task process that writes without end costs the pool's log `LOG_BUDGET` and a line of
    /// `MAX_LINE`: the rest is counted in one WARN, and the end of stderr is still kept for the reason.
    #[test]
    fn what_a_task_process_writes_is_bounded() {
        let mut tail = String::new();
        let ((), log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::new(identity(41));
            let long = vec![b'x'; MAX_LINE * 3];
            lines.push(&long);
            lines.push(b"\n");
            let event = line_of(&warning());
            for _ in 0..(2 * LOG_BUDGET / event.len()) {
                lines.push(&event);
            }
            lines.push(b"thread 'main' panicked at src/lib.rs:1:1:\nthe last words\n");
            tail = lines.finish();
        });
        assert!(log.len() < LOG_BUDGET * 2, "{} bytes logged", log.len());
        let first = log.lines().next().expect("a record");
        assert!(first.len() < MAX_LINE + 200, "{} bytes", first.len());
        let last = log.lines().last().expect("a record");
        assert!(
            last.contains("WARN") && last.contains("more on stderr than the pool logs"),
            "{last}"
        );
        assert!(last.contains("cut_lines=1"), "{last}");
        assert!(!last.contains("unlogged_lines=0"), "{last}");
        // the cut line and the panic: the events aren't kept
        assert!(
            tail.ends_with("panicked at src/lib.rs:1:1:\nthe last words"),
            "{tail:.200}"
        );
        assert_eq!(tail.lines().count(), 3);
        assert!(tail.len() <= TAIL_BYTES);
    }

    /// Relayed events keep their own target and separate typed fields (in both text and JSON
    /// output), and the supervisor's leased task identifiers replace any `root`, `task`, `module`,
    /// `observable` or `message` fields the process wrote.
    #[test]
    fn relayed_events_keep_their_own_target_and_fields_and_replace_claimed_identifiers() {
        let mut fields = serde_json::json!({
            "count": 3,
            "key": "aa",
            "ratio": 0.5,
            "cut": true,
            "root": "ffffffff-0000-4000-8000-000000000000",
            "task": 999,
            "module": "someone_else",
            "observable": "fqdn:forged.example",
            "message": "forged message",
        })
        .as_object()
        .cloned()
        .expect("an object");
        // ensure extra field types also survive
        fields.insert("extra".to_owned(), serde_json::json!([1, 2]));
        let event = TaskLog {
            level: "WARN".to_owned(),
            target: "ace_mod_yara".to_owned(),
            message: "the pool's native copy doesn't load".to_owned(),
            fields,
        };

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(move || writer.clone()),
        );
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(relay(&identity(41), &event), Ok(()));
        });

        let text = buffer.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{text}");
        let record: Value = serde_json::from_str(lines[0]).expect("valid JSON");
        assert_eq!(record["level"], "WARN");
        assert_eq!(record["target"], "ace_mod_yara");
        assert_eq!(
            record["fields"],
            serde_json::json!({
                "message": "the pool's native copy doesn't load",
                "count": 3,
                "cut": true,
                "extra": "[1,2]",
                "key": "aa",
                "ratio": 0.5,
                "root": ROOT,
                "task": 41,
                "module": "example_line_counter_eu",
                "observable": "file:evil.zip.extracted/notes.txt",
            })
        );
    }

    /// An `EnvFilter` directive on a module's target filters relayed events from a task process
    /// just as it filters events written directly in a lookup pool.
    #[test]
    fn env_filter_filters_relayed_events_by_their_own_target() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let filter = tracing_subscriber::EnvFilter::new("warn,ace_mod_yara=debug");
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(false)
                    .with_writer(move || writer.clone()),
            )
            .with(filter);
        let make = |level: &str, target: &str, message: &str| TaskLog {
            level: level.to_owned(),
            target: target.to_owned(),
            message: message.to_owned(),
            fields: Map::new(),
        };
        tracing::subscriber::with_default(subscriber, || {
            let id = identity(41);
            assert_eq!(
                relay(&id, &make("DEBUG", "ace_mod_yara", "yara debug")),
                Ok(())
            );
            assert_eq!(
                relay(&id, &make("TRACE", "ace_mod_yara", "yara trace")),
                Ok(())
            );
            assert_eq!(
                relay(&id, &make("DEBUG", "ace_mod_pdf", "pdf debug")),
                Ok(())
            );
            assert_eq!(relay(&id, &make("WARN", "ace_mod_pdf", "pdf warn")), Ok(()));
        });
        let records: Vec<Value> = buffer
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid JSON"))
            .collect();
        let seen: Vec<(&str, &str, &str)> = records
            .iter()
            .map(|r| {
                (
                    r["level"].as_str().unwrap_or_default(),
                    r["target"].as_str().unwrap_or_default(),
                    r["fields"]["message"].as_str().unwrap_or_default(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("DEBUG", "ace_mod_yara", "yara debug"),
                ("WARN", "ace_mod_pdf", "pdf warn"),
            ]
        );
    }

    /// Relayed events record onto an active OpenTelemetry span with their own target and fields,
    /// verifying that interned `'static` metadata and field names outlive the `on_event` call.
    #[test]
    fn relayed_events_attach_to_opentelemetry_spans_with_target_and_fields() {
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::error::OTelSdkResult;
        use opentelemetry_sdk::trace::{SdkTracerProvider, Span, SpanData, SpanProcessor};

        #[derive(Clone, Debug, Default)]
        struct CaptureSpans(Arc<Mutex<Vec<SpanData>>>);
        impl SpanProcessor for CaptureSpans {
            fn on_start(&self, _: &mut Span, _: &opentelemetry::Context) {}
            fn on_end(&self, span: SpanData) {
                self.0.lock().expect("spans lock").push(span);
            }
            fn force_flush(&self) -> OTelSdkResult {
                Ok(())
            }
            fn shutdown_with_timeout(&self, _: std::time::Duration) -> OTelSdkResult {
                Ok(())
            }
        }

        let captured = CaptureSpans::default();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(captured.clone())
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("ace-rs")));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("pool.task", task = 41_i64);
            let _entered = span.enter();
            assert_eq!(relay(&identity(41), &warning()), Ok(()));
        });

        let spans = captured.0.lock().expect("spans lock");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].events.len(), 1);
        let ev = &spans[0].events.events[0];
        assert_eq!(ev.name, "the pool's native copy doesn't load");
        let attrs: HashMap<String, String> = ev
            .attributes
            .iter()
            .map(|kv| (kv.key.as_str().to_owned(), kv.value.as_str().into_owned()))
            .collect();
        assert_eq!(
            attrs.get("target").map(String::as_str),
            Some("ace_mod_yara")
        );
        assert_eq!(attrs.get("level").map(String::as_str), Some("WARN"));
        assert_eq!(attrs.get("count").map(String::as_str), Some("3"));
        assert_eq!(attrs.get("key").map(String::as_str), Some("aa"));
        assert_eq!(attrs.get("root").map(String::as_str), Some(ROOT));
        assert_eq!(attrs.get("task").map(String::as_str), Some("41"));
        assert_eq!(
            attrs.get("module").map(String::as_str),
            Some("example_line_counter_eu")
        );
    }

    /// Events with empty messages, raw Rust field identifiers (`r#type`), or invalid levels behave
    /// cleanly: empty messages omit the `message` field, raw identifiers pass validation, and an
    /// unknown level returns an error without logging.
    #[test]
    fn empty_message_raw_ident_and_invalid_level() {
        let mut fields = Map::new();
        fields.insert(
            "r#type".to_owned(),
            Value::String("zz_site_orphan".to_owned()),
        );
        let event = TaskLog {
            level: "ERROR".to_owned(),
            target: "ace_pool::task_process".to_owned(),
            message: String::new(),
            fields,
        };
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_ansi(false)
                .with_writer(move || writer.clone()),
        );
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(relay(&identity(41), &event), Ok(()));
            let bad = TaskLog {
                level: "LOUD".to_owned(),
                ..event.clone()
            };
            assert_eq!(
                relay(&identity(41), &bad),
                Err("no level \"LOUD\"".to_owned())
            );
        });
        let text = buffer.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1);
        let record: Value = serde_json::from_str(lines[0]).expect("valid JSON");
        assert_eq!(record["target"], "ace_pool::task_process");
        assert!(record["fields"].get("message").is_none(), "{record}");
        assert_eq!(record["fields"]["r#type"], "zz_site_orphan");
    }

    /// Invalid targets, invalid field names, and events with more than `MAX_FIELDS` fields fall
    /// back to `TARGET` without interning callsites, still stripping forged task identifiers, and
    /// `StderrLines` logs the fallback warning once per task.
    #[test]
    fn invalid_target_or_fields_fall_back_to_task_log_without_leaking_callsites() {
        let cache = Mutex::new(CallsiteCache::new(16, 64 * 1024));
        let cases = vec![
            (
                "invalid target",
                TaskLog {
                    level: "WARN".to_owned(),
                    target: "bad target\nline".to_owned(),
                    message: "bad target".to_owned(),
                    fields: serde_json::json!({"root": "forged", "k": "v"})
                        .as_object()
                        .cloned()
                        .expect("object"),
                },
            ),
            (
                "invalid target",
                TaskLog {
                    level: "WARN".to_owned(),
                    target: "a".repeat(MAX_TARGET_LEN + 1),
                    message: "long target".to_owned(),
                    fields: Map::new(),
                },
            ),
            (
                "invalid field name",
                TaskLog {
                    level: "WARN".to_owned(),
                    target: "ace_mod_yara".to_owned(),
                    message: "bad field".to_owned(),
                    fields: serde_json::json!({"bad key": 1})
                        .as_object()
                        .cloned()
                        .expect("object"),
                },
            ),
            (
                "too many fields",
                TaskLog {
                    level: "WARN".to_owned(),
                    target: "ace_mod_yara".to_owned(),
                    message: "many fields".to_owned(),
                    fields: (0..=MAX_FIELDS)
                        .map(|i| (format!("f{i}"), Value::from(i)))
                        .collect(),
                },
            ),
        ];

        for (expected_reason, event) in &cases {
            let (res, log) =
                ace_testkit::capture_logs(|| relay_with_cache(&cache, &identity(41), event, None));
            let info = res.expect("ok").expect("fallback");
            assert_eq!(
                info,
                FallbackInfo::PerTask {
                    reason: expected_reason
                }
            );
            assert!(log.contains(FALLBACK_TARGET), "{log}");
            assert!(log.contains(&format!("root={ROOT}")), "{log}");
            assert!(log.contains("task=41"), "{log}");
            assert!(!log.contains("forged"), "{log}");
        }
        let guard = cache.lock().expect("cache");
        assert_eq!(
            guard.callsites.len(),
            0,
            "no callsites interned on fallback"
        );
        assert_eq!(guard.interned_bytes, 0, "no bytes interned on fallback");
        drop(guard);

        // Through StderrLines, multiple fallbacks in one task emit only one fallback warning.
        let stderr_cache = Arc::new(Mutex::new(CallsiteCache::new(16, 64 * 1024)));
        let ((), log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::with_cache(identity(41), Arc::clone(&stderr_cache));
            for (_, event) in &cases {
                lines.push(&line_of(event));
            }
            assert_eq!(lines.finish(), "");
        });
        let warnings: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("relayed task event fell back to"))
            .collect();
        assert_eq!(warnings.len(), 1, "{log}");
        for wanted in [
            "WARN",
            "reason=\"invalid target\"",
            &format!("root={ROOT}"),
            "task=41",
            "module=example_line_counter_eu",
            "observable=file:evil.zip.extracted/notes.txt",
        ] {
            assert!(warnings[0].contains(wanted), "{wanted} in {}", warnings[0]);
        }
    }

    /// Global callsite count cap, global byte cap, and per-task cap bound static allocations:
    /// already-cached callsites keep relaying directly, and unseen ones past the cap fall back to
    /// `TARGET` without allocating more entries.
    #[test]
    fn callsite_caps_bound_allocations_and_keep_cached_callsites_working() {
        let make = |target: &str| TaskLog {
            level: "INFO".to_owned(),
            target: target.to_owned(),
            message: format!("from {target}"),
            fields: Map::new(),
        };

        // 1. Global callsite count cap (max 2).
        let cache = Mutex::new(CallsiteCache::new(2, 64 * 1024));
        let ((), log) = ace_testkit::capture_logs(|| {
            assert!(
                relay_with_cache(&cache, &identity(41), &make("mod_a"), None)
                    .expect("ok")
                    .is_none()
            );
            assert!(
                relay_with_cache(&cache, &identity(41), &make("mod_b"), None)
                    .expect("ok")
                    .is_none()
            );
            // Third distinct callsite hits the global count cap.
            let first = relay_with_cache(&cache, &identity(41), &make("mod_c"), None)
                .expect("ok")
                .expect("capped");
            assert_eq!(
                first,
                FallbackInfo::Global {
                    reason: "global callsite count limit reached",
                    first: true,
                }
            );
            // Fourth hits the cap again, without repeating the one-time global warning flag.
            let second = relay_with_cache(&cache, &identity(41), &make("mod_d"), None)
                .expect("ok")
                .expect("capped");
            assert_eq!(
                second,
                FallbackInfo::Global {
                    reason: "global callsite count limit reached",
                    first: false,
                }
            );
            // Already-cached callsite still relays directly under its own target.
            assert!(
                relay_with_cache(&cache, &identity(41), &make("mod_a"), None)
                    .expect("ok")
                    .is_none()
            );
        });
        assert_eq!(cache.lock().expect("cache").callsites.len(), 2);
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 5, "{log}");
        assert!(lines[0].contains("mod_a:"), "{log}");
        assert!(lines[1].contains("mod_b:"), "{log}");
        assert!(
            lines[2].contains(FALLBACK_TARGET) && lines[2].contains("task_target=\"mod_c\""),
            "{log}"
        );
        assert!(
            lines[3].contains(FALLBACK_TARGET) && lines[3].contains("task_target=\"mod_d\""),
            "{log}"
        );
        assert!(lines[4].contains("mod_a:"), "{log}");

        // 2. Global byte cap: allow one callsite (counting both struct and interned string bytes)
        // to fit while a second callsite exceeds `max_bytes`.
        let target_e = format!("mod_e_{}", "a".repeat(194));
        let target_f = format!("mod_f_{}", "b".repeat(194));
        let struct_bytes = std::mem::size_of::<RelayCallsite>() + 10 * std::mem::size_of::<&str>();
        let one_callsite_bytes = struct_bytes + target_e.len();
        let tight = Mutex::new(CallsiteCache::new(100, one_callsite_bytes * 2 - 1));
        let (res, log) = ace_testkit::capture_logs(|| {
            assert!(
                relay_with_cache(&tight, &identity(41), &make(&target_e), None)
                    .expect("ok")
                    .is_none()
            );
            let after_first = tight.lock().expect("tight").interned_bytes;
            assert_eq!(after_first, one_callsite_bytes);

            let second = relay_with_cache(&tight, &identity(41), &make(&target_f), None);
            // Already-cached callsite still relays directly after hitting the byte cap.
            assert!(
                relay_with_cache(&tight, &identity(41), &make(&target_e), None)
                    .expect("ok")
                    .is_none()
            );
            (second, after_first)
        });
        let (second, after_first) = res;
        let info = second.expect("ok").expect("byte capped");
        assert_eq!(
            info,
            FallbackInfo::Global {
                reason: "global callsite byte limit reached",
                first: true,
            }
        );
        assert!(
            log.contains(FALLBACK_TARGET) && log.contains(&format!("task_target=\"{target_f}\"")),
            "{log}"
        );
        let guard = tight.lock().expect("tight");
        assert_eq!(guard.callsites.len(), 1);
        assert_eq!(
            guard.interned_bytes, after_first,
            "capped callsite must not increase interned_bytes"
        );
        drop(guard);

        // 3. Per-task budget cap: a single task can only intern up to its budget.
        let cache = Mutex::new(CallsiteCache::new(100, 64 * 1024));
        let mut budget = TaskCallsiteBudget {
            callsites: 1,
            bytes: MAX_NEW_INTERNED_BYTES_PER_TASK,
        };
        let ((), log) = ace_testkit::capture_logs(|| {
            assert!(
                relay_with_cache(&cache, &identity(41), &make("mod_x"), Some(&mut budget))
                    .expect("ok")
                    .is_none()
            );
            assert_eq!(budget.callsites, 0);
            // Reusing mod_x does not need budget.
            assert!(
                relay_with_cache(&cache, &identity(41), &make("mod_x"), Some(&mut budget))
                    .expect("ok")
                    .is_none()
            );
            // A second unseen target in the same task falls back.
            let capped = relay_with_cache(&cache, &identity(41), &make("mod_y"), Some(&mut budget))
                .expect("ok")
                .expect("task capped");
            assert_eq!(
                capped,
                FallbackInfo::PerTask {
                    reason: "per-task callsite limit reached",
                }
            );
        });
        assert_eq!(cache.lock().expect("cache").callsites.len(), 1);
        let lines: Vec<&str> = log.lines().collect();
        assert!(lines[0].contains("mod_x:"), "{log}");
        assert!(lines[1].contains("mod_x:"), "{log}");
        assert!(
            lines[2].contains(FALLBACK_TARGET) && lines[2].contains("task_target=\"mod_y\""),
            "{log}"
        );
    }

    /// A hostile task emitting many distinct callsites with long targets and field names hits its
    /// per-task interned-byte cap well before exhausting the global 512 KiB cap, so later tasks
    /// still intern and relay their unseen callsites directly.
    #[test]
    fn hostile_task_cannot_exhaust_global_callsite_byte_cap() {
        let cache = Arc::new(Mutex::new(CallsiteCache::new(
            MAX_CALLSITES,
            MAX_INTERNED_BYTES,
        )));
        let make_heavy = |i: usize, level: &str| {
            let prefix = format!("hostile_{i:04}_");
            let target = format!("{prefix}{}", "t".repeat(MAX_TARGET_LEN - prefix.len()));
            let mut fields = Map::new();
            for j in 0..MAX_FIELDS {
                let fprefix = format!("f{i:03}_{j:02}_");
                let name = format!(
                    "{fprefix}{}",
                    "k".repeat(MAX_FIELD_NAME_LEN - fprefix.len())
                );
                fields.insert(name, Value::from(1));
            }
            TaskLog {
                level: level.to_owned(),
                target,
                message: "x".to_owned(),
                fields,
            }
        };

        let ((), hostile_log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::with_cache(identity(41), Arc::clone(&cache));
            for i in 0..49 {
                lines.push(&line_of(&make_heavy(i, "INFO")));
            }
            // Reusing an already-cached target still relays directly after hitting the byte cap.
            lines.push(&line_of(&make_heavy(0, "INFO")));
            assert_eq!(lines.finish(), "");
        });

        let after_hostile = cache.lock().expect("cache").interned_bytes;
        assert!(
            after_hostile <= MAX_NEW_INTERNED_BYTES_PER_TASK,
            "one hostile task interned {after_hostile} bytes (> {MAX_NEW_INTERNED_BYTES_PER_TASK})"
        );
        let hostile_warns: Vec<&str> = hostile_log
            .lines()
            .filter(|l| l.contains("relayed task event fell back to"))
            .collect();
        assert_eq!(hostile_warns.len(), 1, "{hostile_log}");
        for wanted in [
            "WARN",
            "reason=\"per-task callsite byte limit reached\"",
            &format!("root={ROOT}"),
            "task=41",
            "module=example_line_counter_eu",
            "observable=file:evil.zip.extracted/notes.txt",
        ] {
            assert!(
                hostile_warns[0].contains(wanted),
                "{wanted} in {}",
                hostile_warns[0]
            );
        }
        let last_hostile = hostile_log.lines().last().expect("a record");
        assert!(
            last_hostile.contains("hostile_0000_") && !last_hostile.contains(FALLBACK_TARGET),
            "cached target should still relay directly: {last_hostile}"
        );

        // A subsequent legitimate task still interns its own unseen callsite directly.
        let ((), next_log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::with_cache(identity(42), Arc::clone(&cache));
            lines.push(&line_of(&warning()));
            assert_eq!(lines.finish(), "");
        });
        assert!(
            next_log.contains("ace_mod_yara:") && !next_log.contains("task_target="),
            "subsequent task fell back after hostile task: {next_log}"
        );
    }

    /// Disabled events short-circuit before validation and cache lookup under both global-level
    /// and target-scoped `ACE_RS_LOG` filters, interning zero callsites and zero bytes and
    /// emitting no fallback output.
    #[test]
    fn disabled_levels_short_circuit_before_interning_callsites() {
        let cache = Arc::new(Mutex::new(CallsiteCache::new(
            MAX_CALLSITES,
            MAX_INTERNED_BYTES,
        )));
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(false)
                    .with_writer(move || writer.clone()),
            )
            .with(tracing_subscriber::EnvFilter::new("info"));

        tracing::subscriber::with_default(subscriber, || {
            let mut lines = StderrLines::with_cache(identity(41), Arc::clone(&cache));
            for i in 0..53 {
                let prefix = format!("trace_{i:04}_");
                let target = format!("{prefix}{}", "t".repeat(MAX_TARGET_LEN - prefix.len()));
                let mut fields = Map::new();
                for j in 0..MAX_FIELDS {
                    let fprefix = format!("t{i:03}_{j:02}_");
                    let name = format!(
                        "{fprefix}{}",
                        "k".repeat(MAX_FIELD_NAME_LEN - fprefix.len())
                    );
                    fields.insert(name, Value::from(1));
                }
                let event = TaskLog {
                    level: "TRACE".to_owned(),
                    target,
                    message: "disabled trace".to_owned(),
                    fields,
                };
                lines.push(&line_of(&event));
            }
            let debug_event = TaskLog {
                level: "DEBUG".to_owned(),
                target: "ace_mod_yara".to_owned(),
                message: "disabled debug".to_owned(),
                fields: Map::new(),
            };
            lines.push(&line_of(&debug_event));
            assert_eq!(lines.finish(), "");
        });

        let guard = cache.lock().expect("cache");
        assert_eq!(
            guard.callsites.len(),
            0,
            "disabled events interned callsites"
        );
        assert_eq!(guard.interned_bytes, 0, "disabled events interned bytes");
        assert_eq!(buffer.text(), "", "disabled events emitted output");
        drop(guard);

        // Target-scoped filter matching `telemetry::filter_of`: `LevelFilter::current()` is
        // `DEBUG`, so disabled targets must be stopped by `dispatch.enabled(&probe)` rather
        // than the max-level check.
        let scoped_cache = Arc::new(Mutex::new(CallsiteCache::new(
            MAX_CALLSITES,
            MAX_INTERNED_BYTES,
        )));
        let scoped_buffer = Buffer::default();
        let scoped_writer = scoped_buffer.clone();
        let scoped_subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(false)
                    .with_writer(move || scoped_writer.clone()),
            )
            .with(tracing_subscriber::EnvFilter::new(
                "info,ace_mod_yara=debug,ace_pool::task_log::fallback=debug",
            ));

        tracing::subscriber::with_default(scoped_subscriber, || {
            let mut lines = StderrLines::with_cache(identity(42), Arc::clone(&scoped_cache));
            let disabled_debug = TaskLog {
                level: "DEBUG".to_owned(),
                target: "ace_mod_other".to_owned(),
                message: "disabled target debug".to_owned(),
                fields: Map::from_iter([("detail".to_owned(), Value::from("ignored"))]),
            };
            lines.push(&line_of(&disabled_debug));

            let mut too_many_fields = Map::new();
            for j in 0..=MAX_FIELDS {
                too_many_fields.insert(format!("f{j:02}"), Value::from(j));
            }
            let disabled_fallback = TaskLog {
                level: "DEBUG".to_owned(),
                target: "ace_mod_other".to_owned(),
                message: "disabled target fallback".to_owned(),
                fields: too_many_fields,
            };
            lines.push(&line_of(&disabled_fallback));
            assert_eq!(lines.finish(), "");
        });

        let scoped_guard = scoped_cache.lock().expect("scoped cache");
        assert_eq!(
            scoped_guard.callsites.len(),
            0,
            "disabled-target DEBUG event interned callsites"
        );
        assert_eq!(
            scoped_guard.interned_bytes, 0,
            "disabled-target DEBUG event interned bytes"
        );
        assert_eq!(
            scoped_buffer.text(),
            "",
            "disabled-target DEBUG events emitted output"
        );
    }

    /// When a task triggers a per-task validation fallback and then saturates the global cache,
    /// `StderrLines` still logs the one-time global-cap `WARN` with `max_callsites` and
    /// `max_interned_bytes`; later tasks hitting the already-full global cache do not repeat `WARN`.
    #[test]
    fn stderr_lines_logs_global_cap_once_with_cap_sizes_even_after_per_task_warning() {
        let cache = Arc::new(Mutex::new(CallsiteCache::new(1, 64 * 1024)));
        let make = |target: &str| TaskLog {
            level: "INFO".to_owned(),
            target: target.to_owned(),
            message: format!("from {target}"),
            fields: Map::new(),
        };

        // Task 1: validation fallback sets per-task warned flag, then fills and overflows global cap.
        let ((), task1_log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::with_cache(identity(41), Arc::clone(&cache));
            lines.push(&line_of(&make("bad target\nline")));
            lines.push(&line_of(&make("mod_a")));
            lines.push(&line_of(&make("mod_b")));
            assert_eq!(lines.finish(), "");
        });
        let task1_warns: Vec<&str> = task1_log
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("relayed task event fell back to"))
            .collect();
        assert_eq!(
            task1_warns.len(),
            2,
            "expected one per-task WARN and one global-cap WARN: {task1_log}"
        );
        assert!(
            task1_warns[0].contains("reason=\"invalid target\""),
            "{task1_log}"
        );
        assert!(
            task1_warns[1].contains("reason=\"global callsite count limit reached\"")
                && task1_warns[1].contains(&format!("max_callsites={MAX_CALLSITES}"))
                && task1_warns[1].contains(&format!("max_interned_bytes={MAX_INTERNED_BYTES}")),
            "global-cap WARN missing cap sizes: {task1_log}"
        );

        // Task 2: hits already-full global cache and must not emit another WARN.
        let ((), task2_log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::with_cache(identity(42), Arc::clone(&cache));
            lines.push(&line_of(&make("mod_c")));
            assert_eq!(lines.finish(), "");
        });
        let task2_warns: Vec<&str> = task2_log
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("relayed task event fell back to"))
            .collect();
        assert_eq!(
            task2_warns.len(),
            0,
            "subsequent task repeated global-cap WARN: {task2_log}"
        );
        assert!(
            task2_log.contains(FALLBACK_TARGET) && task2_log.contains("task_target=\"mod_c\""),
            "fallback event should still be emitted: {task2_log}"
        );

        // `relay_in` (used by `pub fn relay`) shares the same one-time global-cap WARN helper.
        let relay_cache = Mutex::new(CallsiteCache::new(1, 64 * 1024));
        let ((), relay_log) = ace_testkit::capture_logs(|| {
            assert_eq!(
                relay_in(&relay_cache, &identity(43), &make("mod_r1")),
                Ok(())
            );
            assert_eq!(
                relay_in(&relay_cache, &identity(43), &make("mod_r2")),
                Ok(())
            );
            assert_eq!(
                relay_in(&relay_cache, &identity(43), &make("mod_r3")),
                Ok(())
            );
        });
        let relay_warns: Vec<&str> = relay_log
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("relayed task event fell back to"))
            .collect();
        assert_eq!(relay_warns.len(), 1, "{relay_log}");
        assert!(
            relay_warns[0].contains(&format!("max_callsites={MAX_CALLSITES}"))
                && relay_warns[0].contains(&format!("max_interned_bytes={MAX_INTERNED_BYTES}")),
            "{relay_log}"
        );
    }

    /// `StderrLines` enforces `MAX_NEW_CALLSITES_PER_TASK` per task: events past the cap fall back
    /// to `FALLBACK_TARGET`, already-cached targets still relay directly, and one `WARN` is logged
    /// with `reason` and all task identifier fields.
    #[test]
    fn stderr_lines_enforces_per_task_callsite_cap_and_keeps_cached_targets_working() {
        let cache = Arc::new(Mutex::new(CallsiteCache::new(
            MAX_CALLSITES,
            MAX_INTERNED_BYTES,
        )));
        let make = |i: usize| TaskLog {
            level: "INFO".to_owned(),
            target: format!("task_mod_{i:03}"),
            message: format!("event {i}"),
            fields: Map::new(),
        };

        let ((), log) = ace_testkit::capture_logs(|| {
            let mut lines = StderrLines::with_cache(identity(41), Arc::clone(&cache));
            for i in 0..(MAX_NEW_CALLSITES_PER_TASK + 2) {
                lines.push(&line_of(&make(i)));
            }
            // Already-cached target still relays directly after hitting the per-task cap.
            lines.push(&line_of(&make(0)));
            assert_eq!(lines.finish(), "");
        });

        assert_eq!(
            cache.lock().expect("cache").callsites.len(),
            MAX_NEW_CALLSITES_PER_TASK
        );
        let warnings: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("relayed task event fell back to"))
            .collect();
        assert_eq!(warnings.len(), 1, "{log}");
        for wanted in [
            "WARN",
            "reason=\"per-task callsite limit reached\"",
            &format!("root={ROOT}"),
            "task=41",
            "module=example_line_counter_eu",
            "observable=file:evil.zip.extracted/notes.txt",
        ] {
            assert!(warnings[0].contains(wanted), "{wanted} in {}", warnings[0]);
        }
        let capped_target_1 = format!("task_target=\"task_mod_{MAX_NEW_CALLSITES_PER_TASK:03}\"");
        let capped_target_2 = format!(
            "task_target=\"task_mod_{:03}\"",
            MAX_NEW_CALLSITES_PER_TASK + 1
        );
        assert!(
            log.lines()
                .any(|l| l.contains(FALLBACK_TARGET) && l.contains(&capped_target_1)),
            "{log}"
        );
        assert!(
            log.lines()
                .any(|l| l.contains(FALLBACK_TARGET) && l.contains(&capped_target_2)),
            "{log}"
        );
        let last = log.lines().last().expect("a record");
        assert!(
            last.contains("task_mod_000:") && !last.contains(FALLBACK_TARGET),
            "cached target should still relay directly: {last}"
        );
    }
}
