//! The modules a pool runs, behind one interface each for parsers and lookups, so a pool's
//! runtime handles a leased task without knowing the module's types. Each runs as a component
//! (PLAN.md 2.23): the module as itself, or a named instance of it from the site overlay, keyed
//! by the name its tasks carry.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;

use ace_results::AnalysisType;
use ace_sdk::reads::Reader;
use ace_sdk::tools::{LocalRunner, ToolRunner, ToolSpec};
use ace_sdk::wire::{LeasedTask, RunCost, TaskEnd};
use ace_sdk::writes::WireWrite;
use ace_sdk::{
    CarryingEmail, Component, EmailBodyPart, FileStore, Lookup, Manifest, ModuleError, Outcome,
    Parser, Secrets, SettingsError, TaskContext, load_settings, run_lookup, run_parser,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error("module {module}: {source}")]
    Settings {
        module: &'static str,
        #[source]
        source: SettingsError,
    },
    #[error("module {module}: {source}")]
    Init {
        module: &'static str,
        #[source]
        source: ModuleError,
    },
    #[error("this pool has no module {0}")]
    Unknown(String),
}

/// Why a pool's modules didn't start from the overlay.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Overlay(#[from] ace_sdk::OverlayError),
    #[error(transparent)]
    Setup(#[from] SetupError),
}

/// Where a task runs and what it may use.
pub struct Run<'a> {
    pub task: &'a LeasedTask,
    /// The input file's bytes on this machine, for a file task.
    pub input: Option<&'a Path>,
    /// The body parts of the email that carried the task's file, for a module that reads it.
    pub email_parts: &'a [EmailBodyPart],
    /// The directory of the tree's files the module reads, each named by its sha256.
    pub tree_files: Option<&'a Path>,
    /// Where the module's output files go.
    pub outputs: Arc<dyn FileStore>,
    pub cancel: CancellationToken,
    /// True when the task runs contained (PLAN.md 2.18), so the module avoids what starts
    /// threads.
    pub contained: bool,
    /// What makes the task's reads of ACE's data (PLAN.md 7.2): the lease API, for a lookup.
    pub reader: Option<Arc<dyn Reader>>,
    /// What runs the module's tools (PLAN.md 7.3): the supervisor, for a contained task.
    pub tools: Option<Arc<dyn ToolRunner>>,
    /// The task's latest scan's output archive on this machine (PLAN.md 7.7).
    pub scan_output: Option<&'a Path>,
    /// A lookup's directory for its temporary files, inside the task's own (PLAN.md decision 61).
    pub task_dir: Option<&'a Path>,
}

impl Run<'_> {
    /// What the task's leased form and its fetched file say of the email that carried it.
    /// The task's latest scan, as its module reads it, with its output where the pool put it.
    fn scan(&self) -> Option<ace_sdk::scanners::Scan> {
        self.task.scan.as_ref().map(|scan| ace_sdk::scanners::Scan {
            id: scan.id,
            scanner: scan.scanner.clone(),
            state: scan.state,
            exit_code: scan.exit_code,
            error: scan.error.clone(),
            output: self.scan_output.map(Path::to_path_buf),
            proxied: scan.proxied.clone(),
        })
    }

    fn carrying_email(&self) -> CarryingEmail {
        if self.task.emails_pending {
            return CarryingEmail::Pending;
        }
        match &self.task.carrying_email {
            None => CarryingEmail::Absent,
            Some(_) if self.email_parts.is_empty() => CarryingEmail::NoBody,
            Some(_) => CarryingEmail::Parts(self.email_parts.to_vec()),
        }
    }
}

/// A parser a pool runs, built with its settings.
pub trait PoolParser: Send + Sync {
    fn manifest(&self) -> Manifest;
    /// The name its tasks carry: the module's, or its instance's.
    fn key(&self) -> &str;
    /// The settings block it was built from, which the supervisor hands each of its task
    /// processes, so the process builds it again from the block the pool checked when it started.
    fn settings(&self) -> Option<&Value>;
    /// Runs the module on the task: its end, with how long its `analyze` took (`analyzed`).
    fn run(&self, run: Run<'_>) -> TimedEnd;
}

/// A lookup a pool runs, built with its settings.
pub trait PoolLookup: Send + Sync {
    fn manifest(&self) -> Manifest;
    fn key(&self) -> &str;
    /// Runs the module on the task: its end, with how long its `analyze` took (`analyzed`).
    fn run<'a>(&'a self, run: Run<'a>) -> Pin<Box<dyn Future<Output = TimedEnd> + Send + 'a>>;
}

/// A task's end with what its run cost (PLAN.md 3.6), as a module's run returns it and a task
/// process writes it to its supervisor, with no CPU, which the supervisor adds. The core gets the
/// cost in the end request's headers instead (`ace_sdk::wire::ANALYZE_SECONDS_HEADER`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimedEnd {
    #[serde(default)]
    pub cost: RunCost,
    pub end: TaskEnd,
}

impl TimedEnd {
    /// An end with no cost known.
    pub fn untimed(end: TaskEnd) -> Self {
        TimedEnd {
            cost: RunCost::default(),
            end,
        }
    }
}

/// A module's end with how long its run took (PLAN.md 3.6): `ace_sdk`'s `run_parser` or
/// `run_lookup`, which are the `task` span, the module's `analyze` and the checks before it that can
/// skip the task. The result's encoding for the wire comes after and isn't counted. Its CPU is the
/// supervisor's to add, since only a task's own process has CPU of its own.
fn analyzed(end: TaskEnd, took: std::time::Duration) -> TimedEnd {
    TimedEnd {
        cost: RunCost {
            analyze_seconds: Some(took.as_secs_f64()),
            cpu_seconds: None,
        },
        end,
    }
}

/// A module, its settings and the secrets it declared, under its component's key.
pub struct Entry<M: ace_sdk::Module> {
    module: M,
    settings: Arc<M::Settings>,
    /// The block `settings` was loaded from.
    block: Option<Value>,
    secrets: Secrets,
    /// Its shared connections, each with its own secrets (`ace_sdk::connections`).
    connections: ace_sdk::Connections,
    manifest: Manifest,
    key: String,
}

impl<M: ace_sdk::Module> Entry<M> {
    fn build(
        manifest: Manifest,
        key: &str,
        block: Option<&Value>,
        secrets: &Secrets,
    ) -> Result<Self, SetupError> {
        let settings: M::Settings =
            load_settings(block).map_err(|source| SetupError::Settings {
                module: M::NAME,
                source,
            })?;
        let module = M::init(&settings).map_err(|source| SetupError::Init {
            module: M::NAME,
            source,
        })?;
        Ok(Entry {
            module,
            settings: Arc::new(settings),
            block: block.cloned(),
            secrets: secrets.clone(),
            connections: ace_sdk::Connections::new(),
            manifest,
            key: key.to_owned(),
        })
    }

    fn context(&self, run: &Run<'_>) -> TaskContext<M::Settings> {
        let ctx = TaskContext::new::<M>(
            run.task.root,
            run.task.observable.to_observable(run.input),
            self.settings.clone(),
        )
        .with_secrets(&self.secrets)
        .with_connections(self.connections.clone())
        .with_cancel(run.cancel.clone())
        .with_file_store(run.outputs.clone())
        .with_contained(run.contained)
        .with_task_id(run.task.id)
        .with_component(&self.key)
        .with_yara_rules_below(run.task.yara_rules_below.clone())
        .with_carrying_email(run.carrying_email())
        .with_lists(run.task.lists.clone())
        .with_reader(run.reader.clone())
        .with_dependency_results(run.task.dependency_results.clone())
        .with_dependency_errors(run.task.dependency_errors.clone())
        .with_observables_below(run.task.observables_below.clone())
        .with_added_by(run.task.added_by.clone())
        .with_at_root(run.task.at_root)
        .with_event_time(run.task.event_time)
        .with_gate(run.task.gate.clone())
        .with_related_tags(run.task.related_tags.clone())
        .with_tree(run.task.tree.clone())
        .with_tree_files(run.tree_files.map(Path::to_path_buf))
        .with_tool_runner(run.tools.clone())
        .with_scan(run.scan())
        .with_task_dir(run.task_dir.map(Path::to_path_buf));
        match &run.task.delayed {
            Some(delayed) => ctx.with_delayed(delayed.clone()),
            None => ctx,
        }
    }
}

impl<M: Parser> Entry<M> {
    /// A parser with its settings block, which loads as a site overlay's would.
    pub fn parser(settings: Option<&Value>, secrets: &Secrets) -> Result<Self, SetupError> {
        Entry::build(Manifest::parser::<M>(), M::NAME, settings, secrets)
    }
}

impl<M: Lookup> Entry<M> {
    pub fn lookup(settings: Option<&Value>, secrets: &Secrets) -> Result<Self, SetupError> {
        Entry::build(Manifest::lookup::<M>(), M::NAME, settings, secrets)
    }
}

impl<M: Parser> PoolParser for Entry<M> {
    fn manifest(&self) -> Manifest {
        self.manifest
    }

    fn key(&self) -> &str {
        &self.key
    }

    fn settings(&self) -> Option<&Value> {
        self.block.as_ref()
    }

    fn run(&self, run: Run<'_>) -> TimedEnd {
        let ctx = self.context(&run);
        let started = std::time::Instant::now();
        let outcome = run_parser(&self.module, &ctx);
        let took = started.elapsed();
        analyzed(task_end(outcome, Vec::new()), took)
    }
}

impl<M: Lookup> PoolLookup for Entry<M> {
    fn manifest(&self) -> Manifest {
        self.manifest
    }

    fn key(&self) -> &str {
        &self.key
    }

    fn run<'a>(&'a self, run: Run<'a>) -> Pin<Box<dyn Future<Output = TimedEnd> + Send + 'a>> {
        Box::pin(async move {
            let ctx = self.context(&run);
            // wall time, as ace3's: a lookup's awaits and its share of the runtime count
            let started = std::time::Instant::now();
            let outcome = run_lookup(&self.module, &ctx).await;
            let took = started.elapsed();
            analyzed(task_end(outcome, ctx.take_writes()), took)
        })
    }
}

/// How a module's run ends, as the lease API takes it, with what it wrote (`Module::WRITES`) when
/// it ends with a result or a skip, and with a delay the writes that land with one
/// (`ace_sdk::writes::lands_on_delay`, PLAN.md decision 32). Any other end drops them: a task that
/// fails or is cancelled writes nothing, and one that delays nothing else.
pub fn task_end<D: AnalysisType>(
    outcome: Result<Outcome<D>, ModuleError>,
    writes: Vec<WireWrite>,
) -> TaskEnd {
    match outcome {
        Ok(Outcome::Done(result)) => done(&result, writes, true, None),
        // a result the analysis cache isn't to keep (PLAN.md decision 47)
        Ok(Outcome::DoneNotKept(result)) => done(&result, writes, false, None),
        // one it keeps for less than its module's time to live, whole seconds up, so a part of a
        // second is never taken for none
        Ok(Outcome::DoneKeptFor(result, ttl)) if ttl.is_zero() => {
            done(&result, writes, false, None)
        }
        Ok(Outcome::DoneKeptFor(result, ttl)) => {
            let seconds = ttl.as_secs() + u64::from(ttl.subsec_nanos() > 0);
            done(&result, writes, true, Some(seconds))
        }
        Ok(Outcome::Incomplete(result)) => match result.to_raw() {
            Ok(result) => TaskEnd::Incomplete {
                result,
                writes,
                probes: Default::default(),
            },
            Err(e) => TaskEnd::Failed {
                error: format!("the result doesn't serialize: {e}"),
            },
        },
        Ok(Outcome::Delay(delay)) => TaskEnd::Delay {
            after_seconds: delay.run_after.as_secs_f64(),
            state: delay.state,
            scan: delay.scan,
            writes: writes
                .into_iter()
                .filter(|w| ace_sdk::writes::lands_on_delay(&w.write))
                .collect(),
        },
        Ok(Outcome::Skipped(reason)) => TaskEnd::Skipped { reason, writes },
        Err(ModuleError::Cancelled) => TaskEnd::Cancelled,
        Err(e @ ModuleError::Unavailable(_)) => TaskEnd::Unavailable {
            error: e.to_string(),
        },
        Err(e) => TaskEnd::Failed {
            error: e.to_string(),
        },
    }
}

/// A `Done` end for `result`, kept by the analysis cache or not.
fn done<D: AnalysisType>(
    result: &ace_results::ResultEnvelope<D>,
    writes: Vec<WireWrite>,
    keep: bool,
    keep_for_seconds: Option<u64>,
) -> TaskEnd {
    match result.to_raw() {
        Ok(result) => TaskEnd::Done {
            result,
            writes,
            probes: Default::default(),
            keep,
            keep_for_seconds,
        },
        Err(e) => TaskEnd::Failed {
            error: format!("the result doesn't serialize: {e}"),
        },
    }
}

/// A pool's modules, which a reload of their settings files replaces (PLAN.md decision 65): the
/// pool's runner and supervisor share it, and each task runs on the modules as they were when it
/// started.
#[derive(Clone)]
pub struct ModulesHandle(Arc<std::sync::RwLock<Arc<Modules>>>);

impl ModulesHandle {
    pub fn new(modules: Modules) -> Self {
        ModulesHandle(Arc::new(std::sync::RwLock::new(Arc::new(modules))))
    }

    /// The modules as they are now.
    pub fn now(&self) -> Arc<Modules> {
        // a poisoned lock still holds modules that were built: a panic while swapping one Arc for
        // another leaves either
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the modules for the tasks that start from now.
    pub fn replace(&self, modules: Modules) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(modules);
    }
}

impl From<Arc<Modules>> for ModulesHandle {
    fn from(modules: Arc<Modules>) -> Self {
        ModulesHandle(Arc::new(std::sync::RwLock::new(modules)))
    }
}

/// The modules one pool runs, by name, and the tools its image carries.
#[derive(Default)]
pub struct Modules {
    parsers: BTreeMap<String, Box<dyn PoolParser>>,
    lookups: BTreeMap<String, Box<dyn PoolLookup>>,
    tools: Vec<ToolSpec>,
}

impl Modules {
    pub fn new() -> Self {
        Modules::default()
    }

    pub fn with_parser(mut self, parser: impl PoolParser + 'static) -> Self {
        self.parsers
            .insert(parser.key().to_owned(), Box::new(parser));
        self
    }

    pub fn with_lookup(mut self, lookup: impl PoolLookup + 'static) -> Self {
        self.lookups
            .insert(lookup.key().to_owned(), Box::new(lookup));
        self
    }

    /// The tools the pool's image carries, which its modules may declare (PLAN.md 7.3).
    pub fn with_tools(mut self, tools: &[ToolSpec]) -> Self {
        self.tools = tools.to_vec();
        self
    }

    pub fn tools(&self) -> &[ToolSpec] {
        &self.tools
    }

    /// The tools a module declares that the pool doesn't carry, as `module: tool`.
    pub fn missing_tools(&self) -> Vec<String> {
        self.manifests()
            .iter()
            .flat_map(|m| m.tools.iter().map(move |tool| (m.name, *tool)))
            .filter(|(_, tool)| ace_sdk::tools::find(&self.tools, tool).is_none())
            .map(|(module, tool)| format!("{module}: {tool}"))
            .collect()
    }

    /// A runner of `module`'s tools as plain processes, for a task run in this process with no
    /// containment (`run_in_process`, a replay). None for a module that declares none.
    pub fn local_tools(&self, module: &str) -> std::io::Result<Option<Arc<dyn ToolRunner>>> {
        let Some(parser) = self.parser(module) else {
            return Ok(None);
        };
        let declared = parser.manifest().tools;
        if declared.is_empty() {
            return Ok(None);
        }
        Ok(Some(Arc::new(LocalRunner::new(&self.tools, declared)?)))
    }

    pub fn parser(&self, name: &str) -> Option<&dyn PoolParser> {
        self.parsers.get(name).map(|p| p.as_ref())
    }

    pub fn lookup(&self, name: &str) -> Option<&dyn PoolLookup> {
        self.lookups.get(name).map(|l| l.as_ref())
    }

    /// The keys of every component, parsers and lookups.
    pub fn names(&self) -> Vec<String> {
        self.parsers
            .keys()
            .chain(self.lookups.keys())
            .cloned()
            .collect()
    }

    /// Each component's key and its module's manifest, parsers first.
    pub fn components(&self) -> Vec<(&str, Manifest)> {
        self.parsers
            .iter()
            .map(|(key, p)| (key.as_str(), p.manifest()))
            .chain(
                self.lookups
                    .iter()
                    .map(|(key, l)| (key.as_str(), l.manifest())),
            )
            .collect()
    }

    pub fn manifests(&self) -> Vec<Manifest> {
        self.parsers
            .values()
            .map(|p| p.manifest())
            .chain(self.lookups.values().map(|l| l.manifest()))
            .collect()
    }
}

/// Builds one component of a module type the registry knows.
type Build = fn(&Component, &Secrets, Modules) -> Result<Modules, SetupError>;

fn build_parser<M: Parser>(
    component: &Component,
    secrets: &Secrets,
    modules: Modules,
) -> Result<Modules, SetupError> {
    let entry = Entry::<M>::build(
        component.manifest,
        &component.key,
        component.settings.as_ref(),
        secrets,
    )?;
    Ok(modules.with_parser(entry))
}

fn build_lookup<M: Lookup>(
    component: &Component,
    secrets: &Secrets,
    modules: Modules,
) -> Result<Modules, SetupError> {
    let mut entry = Entry::<M>::build(
        component.manifest,
        &component.key,
        component.settings.as_ref(),
        secrets,
    )?;
    entry.connections = ace_sdk::Connections::resolve(&component.connections, secrets);
    Ok(modules.with_lookup(entry))
}

/// The module types a binary links, so it can build the components a site overlay makes of
/// them without knowing their types.
#[derive(Default)]
pub struct Registry {
    modules: Vec<(Manifest, Build)>,
}

impl Registry {
    pub fn new() -> Self {
        Registry::default()
    }

    pub fn parser<M: Parser>(mut self) -> Self {
        self.modules
            .push((Manifest::parser::<M>(), build_parser::<M>));
        self
    }

    pub fn lookup<M: Lookup>(mut self) -> Self {
        self.modules
            .push((Manifest::lookup::<M>(), build_lookup::<M>));
        self
    }

    /// This registry's modules followed by `other`'s, as a binary that links several pools'.
    pub fn merge(mut self, other: &Registry) -> Self {
        self.modules.extend_from_slice(&other.modules);
        self
    }

    pub fn manifests(&self) -> Vec<Manifest> {
        self.modules.iter().map(|(manifest, _)| *manifest).collect()
    }

    /// The manifest of the module named `name`, when the registry has it.
    pub fn manifest(&self, name: &str) -> Option<Manifest> {
        self.modules
            .iter()
            .map(|(manifest, _)| *manifest)
            .find(|manifest| manifest.name == name)
    }

    /// The pool's modules from the site overlay: every component it makes of the registry's
    /// modules, skipping other pools' sections without a warning, with the secrets their manifests declare and no others (PLAN.md 2.24), read
    /// through `env` and the files the overlay names.
    pub fn start(
        &self,
        pool: &str,
        overlay: &ace_sdk::Overlay,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Modules, StartError> {
        let manifests = self.manifests();
        let components = overlay.for_pool(&manifests).components(&manifests)?;
        let secrets = crate::secrets::resolve_components(pool, &components, overlay, env);
        Ok(self.build(&components, &secrets)?)
    }

    /// Builds each of `components`, with its settings and `secrets`.
    pub fn build(
        &self,
        components: &[Component],
        secrets: &Secrets,
    ) -> Result<Modules, SetupError> {
        components
            .iter()
            .try_fold(Modules::new(), |modules, component| {
                let (_, build) = self
                    .modules
                    .iter()
                    .find(|(manifest, _)| manifest.name == component.manifest.name)
                    .ok_or_else(|| SetupError::Unknown(component.manifest.name.to_owned()))?;
                build(component, secrets, modules)
            })
    }
}

#[cfg(test)]
mod tests {
    /// A replacement is seen by every clone of the handle from then on; what a task took before
    /// stays its own.
    #[test]
    fn replaced_modules_are_the_next_task_s() {
        let handle = super::ModulesHandle::new(super::Modules::new());
        let clone = handle.clone();
        let before = handle.now();
        clone.replace(super::Modules::new().with_tools(&[]));
        assert!(!std::sync::Arc::ptr_eq(&before, &handle.now()));
        assert!(std::sync::Arc::ptr_eq(&clone.now(), &handle.now()));
    }

    /// What a task process writes its supervisor: the end as a field of its own, with the cost
    /// beside it, and a field neither knows refused, as the end alone refused one.
    #[test]
    fn a_timed_end_reads_back_and_refuses_a_field_it_doesnt_know() {
        let timed = TimedEnd {
            cost: RunCost {
                analyze_seconds: Some(0.25),
                cpu_seconds: None,
            },
            end: TaskEnd::Cancelled,
        };
        let json = serde_json::to_value(&timed).expect("serializes");
        assert_eq!(
            json,
            serde_json::json!({"cost": {"analyze_seconds": 0.25}, "end": {"outcome": "cancelled"}})
        );
        assert_eq!(
            serde_json::from_value::<TimedEnd>(json).expect("reads"),
            timed
        );
        for body in [
            r#"{"end":{"outcome":"cancelled"},"extra":1}"#,
            r#"{"cost":{"extra":1},"end":{"outcome":"cancelled"}}"#,
            r#"{"end":{"outcome":"failed","error":"x","extra":1}}"#,
        ] {
            let refused = serde_json::from_str::<TimedEnd>(body);
            assert!(refused.is_err(), "{body}: {refused:?}");
        }
    }

    use super::*;
    use ace_results::ObservableKind;
    use ace_sdk::LocalFileStore;
    use ace_sdk::wire::{CarryingEmail as WireEmail, TaskObservable};
    use uuid::Uuid;

    fn task(carrying_email: Option<WireEmail>, emails_pending: bool) -> LeasedTask {
        LeasedTask {
            id: 1,
            root: Uuid::nil(),
            module: "m".to_owned(),
            attempts: 1,
            lease_expires_at: chrono::Utc::now(),
            lease_seconds: 1.0,
            observable: TaskObservable {
                kind: ObservableKind::File,
                value: String::new(),
                time: None,
                directives: Vec::new(),
                file: None,
                redirection: None,
                relationships: Vec::new(),
            },
            delayed: None,
            input_hashes: Vec::new(),
            carrying_email,
            emails_pending,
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
        }
    }

    /// PLAN.md 7.2: a task's writes go with a result or a skip, and with no other end, except a
    /// `remediation-check`, which goes with a delay too (decision 32).
    #[test]
    fn writes_go_only_with_a_result_or_a_skip() {
        use ace_results::types::brocess::EmailLoggingAnalysis;
        let writes = || {
            vec![
                WireWrite {
                    write: "smtp-log".to_owned(),
                    body: serde_json::json!({"rows": []}),
                },
                WireWrite {
                    write: "remediation-check".to_owned(),
                    body: serde_json::json!({"probe": "vendor"}),
                },
            ]
        };
        let result = ace_results::ResultEnvelope::new(EmailLoggingAnalysis {});
        // an incomplete result goes with its writes, as a result does (PLAN.md decision 34)
        let incomplete = task_end(Ok(Outcome::Incomplete(result.clone())), writes());
        assert!(
            matches!(&incomplete, TaskEnd::Incomplete { writes, .. } if writes.len() == 2),
            "{incomplete:?}"
        );
        let ends = [
            task_end(Ok(Outcome::Done(result)), writes()),
            task_end::<EmailLoggingAnalysis>(Ok(Outcome::Skipped("x".to_owned())), writes()),
            task_end::<EmailLoggingAnalysis>(
                Ok(Outcome::Delay(ace_sdk::Delay::new(
                    std::time::Duration::from_secs(1),
                    std::time::Duration::from_secs(9),
                ))),
                writes(),
            ),
            task_end::<EmailLoggingAnalysis>(Err(ModuleError::other("broke")), writes()),
            task_end::<EmailLoggingAnalysis>(Err(ModuleError::Cancelled), writes()),
        ];
        let carried: Vec<usize> = ends
            .iter()
            .map(|end| match end {
                TaskEnd::Done { writes, .. }
                | TaskEnd::Skipped { writes, .. }
                | TaskEnd::Delay { writes, .. } => writes.len(),
                _ => 0,
            })
            .collect();
        assert_eq!(carried, [2, 2, 1, 0, 0]);
        let TaskEnd::Delay { writes, .. } = &ends[2] else {
            panic!("a delay")
        };
        assert_eq!(writes[0].write, "remediation-check");
    }

    /// PLAN.md decision 47: a result its module asked the cache not to keep goes as a `Done` that
    /// says so, with its writes; a plain one says nothing, and reads back as kept.
    #[test]
    fn a_result_not_to_keep_ends_as_a_done_that_says_so() {
        let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
            lines: 1,
            longest_line: 1,
            first_line: ace_results::Bytes::new(b"x".to_vec()),
            truncated: false,
        });
        let writes = || {
            vec![WireWrite {
                write: "smtp-log".to_owned(),
                body: serde_json::json!({}),
            }]
        };
        let not_kept = task_end(Ok(Outcome::DoneNotKept(result.clone())), writes());
        assert!(
            matches!(&not_kept, TaskEnd::Done { keep: false, writes, .. } if writes.len() == 1),
            "{not_kept:?}"
        );
        let kept = task_end(Ok(Outcome::Done(result)), writes());
        assert!(
            matches!(&kept, TaskEnd::Done { keep: true, .. }),
            "{kept:?}"
        );
        let wire = serde_json::to_value(&not_kept).expect("writes");
        assert_eq!(
            (&wire["outcome"], &wire["keep"]),
            (&serde_json::json!("done"), &serde_json::json!(false)),
            "{wire}"
        );
        let wire = serde_json::to_value(&kept).expect("writes");
        assert!(wire.get("keep").is_none(), "{wire}");
        let back: TaskEnd = serde_json::from_value(wire).expect("reads");
        assert!(matches!(
            back,
            TaskEnd::Done {
                keep: true,
                keep_for_seconds: None,
                ..
            }
        ));
    }

    #[test]
    fn a_result_kept_for_less_ends_as_a_done_with_its_seconds() {
        let result = ace_results::ResultEnvelope::new(ace_sdk::example::LineStats {
            lines: 1,
            longest_line: 1,
            first_line: ace_results::Bytes::new(b"x".to_vec()),
            truncated: false,
        });
        let six_hours = std::time::Duration::from_secs(6 * 3600);
        let end = task_end(
            Ok(Outcome::DoneKeptFor(result.clone(), six_hours)),
            Vec::new(),
        );
        let wire = serde_json::to_value(&end).expect("writes");
        assert_eq!(wire["keep_for_seconds"], 21_600, "{wire}");
        let back: TaskEnd = serde_json::from_value(wire).expect("reads");
        assert!(matches!(
            back,
            TaskEnd::Done {
                keep: true,
                keep_for_seconds: Some(21_600),
                ..
            }
        ));
        // a part of a second is a second, never none; nothing at all is not kept
        let end = task_end(
            Ok(Outcome::DoneKeptFor(
                result.clone(),
                std::time::Duration::from_millis(1),
            )),
            Vec::new(),
        );
        assert!(
            matches!(
                end,
                TaskEnd::Done {
                    keep_for_seconds: Some(1),
                    ..
                }
            ),
            "{end:?}"
        );
        let end = task_end(
            Ok(Outcome::DoneKeptFor(result, std::time::Duration::ZERO)),
            Vec::new(),
        );
        assert!(
            matches!(
                end,
                TaskEnd::Done {
                    keep: false,
                    keep_for_seconds: None,
                    ..
                }
            ),
            "{end:?}"
        );
    }

    #[test]
    fn a_module_is_told_what_its_lease_and_its_fetched_file_say_of_the_email() {
        let dir = tempfile::tempdir().expect("a directory");
        let store: Arc<dyn FileStore> =
            Arc::new(LocalFileStore::new(dir.path().join("o")).expect("a store"));
        let parts = [EmailBodyPart {
            path: dir.path().join("email_body.0"),
            html: true,
        }];
        let state = |task: &LeasedTask, email_parts: &[EmailBodyPart]| {
            Run {
                task,
                input: None,
                email_parts,
                tree_files: None,
                outputs: store.clone(),
                cancel: CancellationToken::new(),
                contained: false,
                reader: None,
                tools: None,
                scan_output: None,
                task_dir: None,
            }
            .carrying_email()
        };
        let email = task(Some(WireEmail { parts: Vec::new() }), false);
        assert_eq!(state(&task(None, true), &[]), CarryingEmail::Pending);
        assert_eq!(state(&task(None, false), &[]), CarryingEmail::Absent);
        assert_eq!(state(&email, &[]), CarryingEmail::NoBody);
        assert_eq!(state(&email, &parts), CarryingEmail::Parts(parts.to_vec()));
    }

    /// A peer that couldn't be reached ends the task as unavailable, which the core runs again
    /// later; any other failure ends it failed, and both drop what it wrote.
    #[test]
    fn an_unavailable_peer_ends_the_task_for_a_retry() {
        use ace_results::types::rdap::RdapAnalysis;
        let unavailable: Result<Outcome<RdapAnalysis>, _> =
            Err(ModuleError::Unavailable("the vendor answered 429".into()));
        assert_eq!(
            task_end(unavailable, Vec::new()),
            TaskEnd::Unavailable {
                error: "peer unavailable: the vendor answered 429".to_owned()
            }
        );
        let other: Result<Outcome<RdapAnalysis>, _> = Err(ModuleError::other("a bug"));
        assert_eq!(
            task_end(other, Vec::new()),
            TaskEnd::Failed {
                error: "a bug".to_owned()
            }
        );
    }

    /// A named instance's task runs with the instance's name as its component, so a monitor record
    /// its module writes names the instance, as the task and its result do.
    #[test]
    fn an_instance_s_monitor_record_names_the_instance() {
        use ace_sdk::example::Resolver;
        let secrets = Secrets::new().with("resolver_token", ace_sdk::Secret::new("t"));
        let settings = serde_json::json!({
            "hosts": {"example.com": ["192.0.2.1"]},
            "monitor": "example.answered",
        });
        let entry = Entry::<Resolver>::build(
            Manifest::lookup::<Resolver>(),
            "eu_resolver",
            Some(&settings),
            &secrets,
        )
        .expect("the instance builds");
        let mut leased = task(None, false);
        leased.module = "eu_resolver".to_owned();
        leased.observable.kind = ObservableKind::Fqdn;
        leased.observable.value = "example.com".to_owned();
        let dir = tempfile::tempdir().expect("a directory");
        let run = Run {
            task: &leased,
            input: None,
            email_parts: &[],
            tree_files: None,
            outputs: Arc::new(LocalFileStore::new(dir.path().join("o")).expect("a store")),
            cancel: CancellationToken::new(),
            contained: false,
            reader: None,
            tools: None,
            scan_output: None,
            task_dir: None,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let capture = ace_testkit::LogCapture::this_thread();
        let timed = runtime.block_on(PoolLookup::run(&entry, run));
        assert!(matches!(timed.end, TaskEnd::Done { .. }), "{:?}", timed.end);
        let log = capture.text();
        let records: Vec<&str> = log
            .lines()
            .filter_map(|line| line.find("ace_monitor: ").map(|at| &line[at..]))
            .collect();
        assert_eq!(
            records,
            [
                "ace_monitor: MONITOR (example.answered): {\"addresses\":1} \
                 path=\"example.answered\" value={\"addresses\":1} \
                 root=00000000-0000-0000-0000-000000000000 task=1 module=eu_resolver \
                 observable=fqdn:example.com"
            ],
            "{log}"
        );
    }
}
