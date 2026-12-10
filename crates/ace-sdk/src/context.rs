//! What a module sees while it runs one task.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ace_results::types::file_type::TypeFacts;
use ace_results::{
    AlertPath, AnalysisType, FileRole, NewFile, ObservableKind, ObservableRef, Relationship,
    RelationshipKind, Sha256, YaraMeta,
};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::files::{FileOutputError, FileStore, write_file};
use crate::lists::{List, ListSpec, WireList};
use crate::module::{Module, ModuleError};
use crate::rate_limits::{
    MAX_PAUSE, MIN_PAUSE, PauseRequest, RateLimit, Slot, SlotAnswer, SlotRequest,
};
use crate::reads::{Read as DeclaredRead, ReadError, ReadKind, Reader};
use crate::root_cache::{
    CLAIM_READ, ClaimAnswer, ClaimRequest, PUT_READ, PutAnswer, PutRequest, RELEASE_READ,
    ReleaseAnswer, ReleaseRequest, RootCacheClaim,
};
use crate::scanners::{Scan, ScanInput};
use crate::tools::{TIMEOUT_MARGIN, ToolError, ToolOutput, ToolRun, ToolRunner};
use crate::tree::TreeView;
use crate::wire::RelatedTags;
use crate::writes::{WireWrite, Write as DeclaredWrite, WriteKind};

/// The observable a task analyzes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observable {
    pub kind: ObservableKind,
    /// The value, as ace3 stores it. For a file it is the sha256 in hex.
    pub value: String,
    pub time: Option<DateTime<Utc>>,
    /// Set when `kind` is `file` and the task has its bytes: a parser's.
    pub file: Option<InputFile>,
    /// A file's path inside the alert, which a lookup gets too, without the bytes: its pool can't
    /// reach the bucket.
    pub path: Option<AlertPath>,
    /// The observable's directives, such as `original_email` or `no_scan`.
    pub directives: Vec<String>,
    /// The observable that stands for this one when something acts on it, as ace3's
    /// `redirection`, such as the Office document a part came out of.
    pub redirection: Option<ObservableRef>,
    /// Its relationships to other observables, such as a command line `executed_on` a host.
    pub relationships: Vec<Relationship>,
}

impl Observable {
    pub fn new(kind: ObservableKind, value: impl Into<String>) -> Self {
        Observable {
            kind,
            value: value.into(),
            time: None,
            file: None,
            path: None,
            directives: Vec::new(),
            redirection: None,
            relationships: Vec::new(),
        }
    }

    pub fn file(file: InputFile) -> Self {
        Observable {
            kind: ObservableKind::File,
            value: file.sha256.to_hex(),
            time: None,
            path: Some(file.path.clone()),
            file: Some(file),
            directives: Vec::new(),
            redirection: None,
            relationships: Vec::new(),
        }
    }

    pub fn with_directive(mut self, directive: impl Into<String>) -> Self {
        self.directives.push(directive.into());
        self
    }

    pub fn has_directive(&self, directive: &str) -> bool {
        self.directives.iter().any(|d| d == directive)
    }

    pub fn with_relationship(mut self, relationship: Relationship) -> Self {
        self.relationships.push(relationship);
        self
    }

    /// The first relationship of this kind, as ace3's `get_relationship_by_type`.
    pub fn relationship(&self, kind: RelationshipKind) -> Option<&Relationship> {
        self.relationships.iter().find(|r| r.kind == kind)
    }
}

impl fmt::Display for Observable {
    /// `kind:value`, or `file:<path inside the alert>` for a file, cut to 200 characters.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match &self.file {
            Some(file) => file.path.as_str(),
            None => &self.value,
        };
        match value.char_indices().nth(200) {
            Some((end, _)) => write!(f, "{}:{}...", self.kind, &value[..end]),
            None => write!(f, "{}:{value}", self.kind),
        }
    }
}

/// A file observable's record, and where its bytes are on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputFile {
    /// The file's path inside the alert.
    pub path: AlertPath,
    pub sha256: Sha256,
    pub size: u64,
    pub yara_meta: Vec<YaraMeta>,
    /// libmagic's mime type for the bytes: the type step's (`facts`). None when the file's type is
    /// unknown.
    pub mime_type: Option<String>,
    /// The file's type, what the type step found in its bytes (PLAN.md decision 25). None when the
    /// type step failed, and for the type step's own task.
    pub facts: Option<TypeFacts>,
    /// What its producer made it, under its analysis path.
    pub role: Option<FileRole>,
    /// A local copy of the bytes, which the pool fetched before the task started.
    pub local_path: PathBuf,
}

impl InputFile {
    /// The file's name inside the alert.
    pub fn name(&self) -> &str {
        self.path.name()
    }
}

/// A secret's value. Its `Debug` output hides the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<hidden>)")
    }
}

/// The secrets a pool resolved, by name.
#[derive(Debug, Clone, Default)]
pub struct Secrets(BTreeMap<String, Secret>);

impl Secrets {
    pub fn new() -> Self {
        Secrets::default()
    }

    pub fn with(mut self, name: impl Into<String>, value: Secret) -> Self {
        self.0.insert(name.into(), value);
        self
    }

    /// The secret named `name`, if it was resolved.
    pub fn get(&self, name: &str) -> Option<&Secret> {
        self.0.get(name)
    }

    /// The names of the secrets held, in order.
    pub fn names(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }

    /// Only the secrets named in `declared`.
    pub fn only(&self, declared: &[&str]) -> Secrets {
        Secrets(
            self.0
                .iter()
                .filter(|(name, _)| declared.contains(&name.as_str()))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
        )
    }
}

/// A task that runs again after a delay, and what the module left for the next run.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayedRun {
    /// The state from the module's last `Delay`.
    pub state: serde_json::Value,
    /// When the module first asked for a delay. A delay's timeout counts from here.
    pub first_delayed_at: DateTime<Utc>,
    /// How many times the module has asked for a delay.
    pub delays: u32,
}

/// The email that carried a task's observable, for a module that reads it
/// (`Module::READS_CARRYING_EMAIL`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CarryingEmail {
    /// An email in the root hasn't been parsed yet, and it may be this one. The module delays if it
    /// needs to know.
    Pending,
    /// No email carried it, or the module doesn't read one.
    #[default]
    Absent,
    /// An email carried it, and it has no text or HTML body part.
    NoBody,
    /// An email carried it, with these body parts, in the order the email module extracted them,
    /// each's bytes here on this machine: ace3's `EmailAnalysis.body_parts`.
    Parts(Vec<EmailBodyPart>),
}

/// A text or HTML body part of the email that carried a task's observable.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailBodyPart {
    /// Where its bytes are.
    pub path: PathBuf,
    /// An HTML part (ace3's `is_html_body_part`), rather than plain text.
    pub html: bool,
}

/// What a module gets for one task: the observable, its settings, the secrets it declared, a
/// cancellation token, its deadline, and the state of a delayed run.
pub struct TaskContext<S> {
    root: Uuid,
    /// The component the task runs as, which its monitor records carry: the module's name, or a
    /// named instance's (`with_component`).
    component: String,
    observable: Observable,
    settings: Arc<S>,
    secrets: Secrets,
    declared_secrets: &'static [&'static str],
    /// The shared connections bound to the module's slots, with their secrets by role.
    connections: crate::connections::Connections,
    cancel: CancellationToken,
    deadline: Instant,
    now: DateTime<Utc>,
    delayed: Option<DelayedRun>,
    files: Option<Arc<dyn FileStore>>,
    contained: bool,
    yara_rules_below: Vec<String>,
    task: Option<i64>,
    carrying_email: CarryingEmail,
    /// The lists the module declared, by name, each empty until the task's are added.
    lists: BTreeMap<&'static str, List>,
    declared_reads: &'static [DeclaredRead],
    reader: Option<Arc<dyn Reader>>,
    declared_writes: &'static [DeclaredWrite],
    declared_rate_limits: &'static [&'static str],
    uses_root_cache: bool,
    /// What the task wrote so far, sent with its end.
    writes: Mutex<Vec<WireWrite>>,
    /// The results the observable has from the modules this one depends on, by module.
    dependency_results: BTreeMap<String, serde_json::Value>,
    /// Why each of those results' modules said it failed, by module, for those that did.
    dependency_errors: BTreeMap<String, String>,
    observables_below: Vec<ObservableRef>,
    added_by: Vec<String>,
    /// The observable came with its root's submission, for a module that reads `added_by`.
    at_root: bool,
    related_tags: Vec<RelatedTags>,
    tree: Option<TreeView>,
    /// The root's event time, for a module that reads it (`Module::READS_EVENT_TIME`).
    event_time: Option<crate::wire::RootEventTime>,
    /// What the module's declaration reads that `analyze` may not see: only `facts` reads it.
    gate: crate::wire::Gate,
    /// What the module declares it reads, so a context never holds what it doesn't
    /// (`crate::takes`, *Reads that only decide*).
    reads_added_by: bool,
    reads_tree: bool,
    reads_event_time: bool,
    /// False when only the declaration reads `dependency_results` (`Module::READS_DEPENDENCIES`).
    reads_dependencies: bool,
    /// Where the pool put the tree's files the module reads, each named by its sha256.
    tree_files: Option<PathBuf>,
    declared_tools: &'static [&'static str],
    /// What runs the module's tools (PLAN.md 7.3).
    tools: Option<Arc<dyn ToolRunner>>,
    /// The task's latest scan (PLAN.md 7.7), for a module that asked for one.
    scan: Option<Scan>,
    /// A lookup's own directory for the task's temporary files (PLAN.md decision 61).
    task_dir: Option<PathBuf>,
}

impl<S> TaskContext<S> {
    /// A context for a task of module `M`, with no secrets, the deadline from `M::RESOURCES`,
    /// and a fresh cancellation token. Only the secrets `M` declares can be added or read.
    pub fn new<M: Module<Settings = S>>(
        root: Uuid,
        observable: Observable,
        settings: Arc<S>,
    ) -> Self {
        TaskContext {
            root,
            component: M::NAME.to_owned(),
            observable,
            settings,
            secrets: Secrets::new(),
            declared_secrets: M::SECRETS,
            connections: crate::connections::Connections::new(),
            cancel: CancellationToken::new(),
            deadline: Instant::now() + M::RESOURCES.timeout,
            now: Utc::now(),
            delayed: None,
            files: None,
            contained: false,
            yara_rules_below: Vec::new(),
            task: None,
            carrying_email: CarryingEmail::Absent,
            lists: M::LISTS
                .iter()
                .map(|spec| (spec.name, List::empty(spec.name)))
                .collect(),
            declared_reads: M::READS,
            reader: None,
            declared_writes: M::WRITES,
            declared_rate_limits: M::RATE_LIMITS,
            uses_root_cache: M::USES_ROOT_CACHE,
            writes: Mutex::new(Vec::new()),
            dependency_results: BTreeMap::new(),
            dependency_errors: BTreeMap::new(),
            observables_below: Vec::new(),
            added_by: Vec::new(),
            at_root: false,
            related_tags: Vec::new(),
            tree: None,
            event_time: None,
            gate: crate::wire::Gate::default(),
            reads_added_by: M::READS_ADDED_BY,
            reads_tree: M::READS_TREE,
            reads_event_time: M::READS_EVENT_TIME,
            reads_dependencies: M::READS_DEPENDENCIES,
            tree_files: None,
            declared_tools: M::TOOLS,
            tools: None,
            scan: None,
            task_dir: None,
        }
    }

    /// The task's latest scan, with its output archive on this machine (PLAN.md 7.7).
    pub fn with_scan(mut self, scan: Option<Scan>) -> Self {
        self.scan = scan;
        self
    }

    /// The scan the task's module asked for in its last delay, once the core has one for it: ended,
    /// or still pending when the delay ran out first. None before the module asked for one.
    pub fn scan(&self) -> Option<&Scan> {
        self.scan.as_ref()
    }

    /// Stores `bytes` for a scan to copy into its scanner's input directory at `name`, and returns
    /// the input to put in the `ScanRequest`. The pool uploads it with the task's delay.
    pub fn write_scan_input(&self, name: &str, bytes: &[u8]) -> Result<ScanInput, ModuleError> {
        if !crate::scanners::is_input_name(name) {
            return Err(ModuleError::other(format!("the scan input name {name:?}")));
        }
        let store = self
            .files
            .as_deref()
            .ok_or_else(|| ModuleError::other(FileOutputError::NoStore))?;
        let (sha256, size) = store.put(&mut &bytes[..])?;
        Ok(ScanInput {
            name: name.to_owned(),
            sha256,
            size,
        })
    }

    /// What runs the task's tools: the supervisor, or a `LocalRunner`.
    pub fn with_tool_runner(mut self, runner: Option<Arc<dyn ToolRunner>>) -> Self {
        self.tools = runner;
        self
    }

    /// Runs a tool the module declared in `Module::TOOLS` (PLAN.md 7.3) and waits for it. Its timeout
    /// is cut to the task's time left, less ace3's margin, and is at least a second. A run that was
    /// stopped, at its timeout or for its output, is an `Ok` whose status says so; an `Err` is a tool
    /// the module or the pool doesn't have, or one that couldn't start, which fails the task.
    pub fn run_tool(&self, run: ToolRun) -> Result<ToolOutput, ModuleError> {
        if !self.declared_tools.contains(&run.tool.as_str()) {
            return Err(ModuleError::other(ToolError::Undeclared(run.tool)));
        }
        let runner = self
            .tools
            .as_ref()
            .ok_or_else(|| ModuleError::other(ToolError::NoRunner))?;
        let allowed = self
            .time_left()
            .saturating_sub(TIMEOUT_MARGIN)
            .max(Duration::from_secs(1));
        let run = ToolRun {
            timeout: run.timeout.min(allowed),
            ..run
        };
        runner.run(&run).map_err(ModuleError::other)
    }

    /// The directory where the module puts files it hands to its tools, such as an image it made.
    /// None when the task has no tool runner.
    pub fn scratch_dir(&self) -> Option<&std::path::Path> {
        self.tools.as_deref().map(ToolRunner::scratch)
    }

    /// The task's own directory, where the pool puts a lookup's task.
    pub fn with_task_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.task_dir = dir;
        self
    }

    /// A directory of the task's own, empty when the task starts, for a lookup's temporary files,
    /// such as a download streamed to disk (PLAN.md decision 61). The pool removes it, and all it
    /// holds, when the task ends, however it ends, as it does a task's input. A contained lookup pool
    /// may write there. None for a parser, whose tools have `scratch_dir`, and for a context
    /// built without one.
    pub fn task_dir(&self) -> Option<&std::path::Path> {
        self.task_dir.as_deref()
    }

    /// Writes to ACE's own data (PLAN.md 7.2), a write the module declared in `Module::WRITES`.
    /// Nothing is written yet: the write goes with the task's end, and lands only if that end is a
    /// result or a skip, in the end's transaction.
    pub fn write<W: WriteKind>(&self, body: &W::Body) -> Result<(), ModuleError> {
        let name = W::WRITE.name;
        if !self.declared_writes.contains(&W::WRITE) {
            return Err(ModuleError::other(format!(
                "write {name:?} isn't declared in the module's WRITES"
            )));
        }
        let body = serde_json::to_value(body)
            .map_err(|e| ModuleError::other(format!("write {name:?}: {e}")))?;
        self.writes
            .lock()
            .map_err(|_| ModuleError::other("the task's writes are poisoned"))?
            .push(WireWrite {
                write: name.to_owned(),
                body,
            });
        Ok(())
    }

    /// What the task wrote, in order, for its end. Taking them leaves none.
    pub fn take_writes(&self) -> Vec<WireWrite> {
        self.writes
            .lock()
            .map(|mut writes| std::mem::take(&mut *writes))
            .unwrap_or_default()
    }

    /// The results the core sent with the task: the observable's results from the modules in
    /// `Module::DEPENDS_ON`, by module.
    pub fn with_dependency_results(
        mut self,
        results: impl IntoIterator<Item = (String, serde_json::Value)>,
    ) -> Self {
        self.dependency_results = results.into_iter().collect();
        self
    }

    /// The details of the observable's result from the module that writes `D`, which this module
    /// depends on. None when it has none, or when only the module's declaration reads its
    /// dependencies (`Module::READS_DEPENDENCIES`).
    pub fn dependency_result<D: AnalysisType>(&self) -> Result<Option<D>, ModuleError> {
        self.dependency_details()
            .get(D::MODULE)
            .map(|details| {
                serde_json::from_value(details.clone()).map_err(|e| {
                    ModuleError::other(format!("{}'s result doesn't read: {e}", D::MODULE))
                })
            })
            .transpose()
    }

    /// The reasons the core sent with the task for the dependency results whose modules said they
    /// failed, by module.
    pub fn with_dependency_errors(
        mut self,
        errors: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        self.dependency_errors = errors.into_iter().collect();
        self
    }

    /// The details of the observable's results from the modules this one depends on, by module.
    /// Empty when only the module's declaration reads them (`Module::READS_DEPENDENCIES`).
    pub fn dependency_details(&self) -> &BTreeMap<String, serde_json::Value> {
        static NONE: BTreeMap<String, serde_json::Value> = BTreeMap::new();
        if self.reads_dependencies {
            &self.dependency_results
        } else {
            &NONE
        }
    }

    /// The dependencies' results the module's declaration reads, whether or not `analyze` may
    /// (`crate::module::declined`).
    pub(crate) fn declaration_results(&self) -> &BTreeMap<String, serde_json::Value> {
        &self.dependency_results
    }

    /// The facts the task carries that a module's declaration reads (`crate::takes`): the gate's
    /// for which modules added the observable, whether it came with the submission, where its
    /// directives came from and the mode.
    /// Only the pool's check of the declaration reads them (`crate::module::declined`), so
    /// `analyze` can't.
    pub(crate) fn facts<'a>(
        &'a self,
        results: &'a BTreeMap<String, serde_json::Value>,
    ) -> crate::takes::Facts<'a> {
        let observable = &self.observable;
        crate::takes::Facts {
            kind: observable.kind,
            directives: &observable.directives,
            directive_sources: &self.gate.directive_sources,
            relationships: &observable.relationships,
            redirected: observable.redirection.is_some(),
            added_by: &self.gate.added_by,
            at_root: self.gate.at_root,
            mode: self.gate.mode.as_deref(),
            // a parser has the file's record with its bytes, as a lookup that reads its input file
            // does (`Module::READS_INPUT_FILE`); another lookup has its path alone
            file: match (&observable.file, &observable.path) {
                (Some(file), _) => Some(crate::takes::FileFacts {
                    path: file.path.as_str(),
                    size: Some(file.size),
                    facts: file.facts.as_ref(),
                    role: file.role,
                    yara_meta: Some(&file.yara_meta),
                }),
                (None, Some(path)) => Some(crate::takes::FileFacts {
                    path: path.as_str(),
                    size: None,
                    facts: None,
                    role: None,
                    yara_meta: None,
                }),
                (None, None) => None,
            },
            results,
            // the tree isn't in the lease: a condition on it is unknown here, and holds
            origins: None,
        }
    }

    /// Why the module that writes `D`, which this module depends on, said it failed on the
    /// observable (`ResultEnvelope::error`). None when it didn't fail or has no result. Its
    /// details are then a partial result, so a module that needs the whole of them checks this
    /// first, as ace3's modules check `analysis.error` before trusting another's analysis.
    pub fn dependency_error<D: AnalysisType>(&self) -> Option<&str> {
        if !self.reads_dependencies {
            return None;
        }
        self.dependency_errors.get(D::MODULE).map(String::as_str)
    }

    /// The observables below the task's one, of the types the module reads there
    /// (`Module::READS_BELOW`).
    pub fn with_observables_below(mut self, observables: Vec<ObservableRef>) -> Self {
        self.observables_below = observables;
        self
    }

    /// The observables of the types in `Module::READS_BELOW` found below the task's observable, for
    /// a module that runs last.
    pub fn observables_below(&self) -> &[ObservableRef] {
        &self.observables_below
    }

    /// The modules whose results added the task's observable (`Module::READS_ADDED_BY`). Dropped
    /// for a module that doesn't declare it reads them.
    pub fn with_added_by(mut self, modules: Vec<String>) -> Self {
        if self.reads_added_by {
            self.added_by = modules;
        }
        self
    }

    /// The modules whose results added the task's observable, by name, for a module that reads
    /// them: the analyses ace3's `iterate_all_references` finds holding it. Empty for any other,
    /// whatever its declaration reads.
    pub fn added_by(&self) -> &[String] {
        &self.added_by
    }

    /// Whether the observable came with its root's submission (`Module::READS_ADDED_BY`). Dropped
    /// for a module that doesn't declare it reads which modules added it.
    pub fn with_at_root(mut self, at_root: bool) -> Self {
        self.at_root = at_root && self.reads_added_by;
        self
    }

    /// True when the observable came with its root's submission, as ace3's root analysis holds it
    /// among its own observables (`root.observables`), for a module that reads which modules added
    /// it. False for any other.
    pub fn at_root(&self) -> bool {
        self.at_root
    }

    /// The root's event time as the core sent it (`Module::READS_EVENT_TIME`). Dropped for a
    /// module that doesn't declare it reads it.
    pub fn with_event_time(mut self, event_time: Option<crate::wire::RootEventTime>) -> Self {
        if self.reads_event_time {
            self.event_time = event_time;
        }
        self
    }

    /// The root's event time, ace3's `get_root().event_time`, for a module that reads it
    /// (`Module::READS_EVENT_TIME`): when the alert's event happened, or the time ACE gave the root
    /// when its submitter gave none. None for a root with no time, and for any other module.
    pub fn event_time(&self) -> Option<DateTime<Utc>> {
        self.event_time.and_then(|e| e.time)
    }

    /// Where the root's event time came from, for a module that reads it.
    pub fn event_time_source(&self) -> Option<crate::wire::EventTimeSource> {
        self.event_time.map(|e| e.source)
    }

    /// What the module's declaration reads that `analyze` may not see (`wire::Gate`): the pool's
    /// check of the declaration reads it, and nothing else can.
    pub fn with_gate(mut self, gate: crate::wire::Gate) -> Self {
        self.gate = gate;
        self
    }

    /// The tags of the observables the task's observable is related to
    /// (`Module::READS_RELATED_TAGS`).
    pub fn with_related_tags(mut self, related: Vec<RelatedTags>) -> Self {
        self.related_tags = related;
        self
    }

    /// The tags of `observable`, one the task's observable has a relationship to, for a module
    /// that reads them. None for any other.
    pub fn related_tags(&self, observable: &ObservableRef) -> Option<&[String]> {
        self.related_tags
            .iter()
            .find(|r| &r.observable == observable)
            .map(|r| r.tags.as_slice())
    }

    /// The root's tree as the core sent it (`Module::READS_TREE`). Dropped for a module that
    /// doesn't declare it reads it.
    pub fn with_tree(mut self, tree: Option<TreeView>) -> Self {
        if self.reads_tree {
            self.tree = tree;
        }
        self
    }

    /// The root's tree when the task was leased, for a module that reads it. None for any other.
    pub fn tree(&self) -> Option<&TreeView> {
        self.tree.as_ref()
    }

    /// The directory where the pool put the tree's files the module reads, each named by its
    /// sha256 (`Module::READS_TREE_FILES`).
    pub fn with_tree_files(mut self, dir: Option<PathBuf>) -> Self {
        self.tree_files = dir;
        self
    }

    /// Where a file of the tree is on this machine, for one the module reads
    /// (`Module::READS_TREE_FILES`) and the core sent. None for any other.
    pub fn tree_file(&self, sha256: &str) -> Option<PathBuf> {
        let valid = sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit());
        let path = self.tree_files.as_ref()?.join(sha256);
        (valid && path.is_file()).then_some(path)
    }

    /// What makes the task's reads (`Module::READS`): the pool's lease API client.
    pub fn with_reader(mut self, reader: Option<Arc<dyn Reader>>) -> Self {
        self.reader = reader;
        self
    }

    /// Reads ACE's own data through the core (PLAN.md 7.2), a read the module declared in
    /// `Module::READS`. A miss is an empty answer, not an error. The core or its store being down
    /// is `Unavailable`, so the task runs again later, and a lost lease is `Cancelled`.
    pub async fn read<R: ReadKind>(&self, request: &R::Request) -> Result<R::Answer, ModuleError> {
        let name = R::READ.name;
        if !self.declared_reads.contains(&R::READ) {
            return Err(ModuleError::other(format!(
                "read {name:?} isn't declared in the module's READS"
            )));
        }
        let (Some(reader), Some(task)) = (&self.reader, self.task) else {
            return Err(ModuleError::other(format!(
                "read {name:?} needs a task leased through the lease API"
            )));
        };
        let request = serde_json::to_value(request)
            .map_err(|e| ModuleError::other(format!("read {name:?}: {e}")))?;
        let answer = reader
            .read(task, name, request)
            .await
            .map_err(|e| match e {
                ReadError::Unavailable { .. } => ModuleError::Unavailable(e.into()),
                ReadError::LeaseLost(_) => ModuleError::Cancelled,
                other => ModuleError::Other(other.into()),
            })?;
        serde_json::from_value(answer)
            .map_err(|e| ModuleError::other(format!("read {name:?}'s answer doesn't read: {e}")))
    }

    /// The reader and task a take or pause of rate limit `name` goes through, once the module
    /// declares the limit.
    fn rate_limit_reader(&self, name: &str) -> Result<(&dyn Reader, i64), ModuleError> {
        if !self.declared_rate_limits.contains(&name) {
            return Err(ModuleError::other(format!(
                "rate limit {name:?} isn't declared in the module's RATE_LIMITS"
            )));
        }
        match (&self.reader, self.task) {
            (Some(reader), Some(task)) => Ok((reader.as_ref(), task)),
            _ => Err(ModuleError::other(format!(
                "rate limit {name:?} needs a task leased through the lease API"
            ))),
        }
    }

    /// Takes one of the `limit.limit` calls `limit.name` allows in any `limit.window`, counted across
    /// every process by the core (PLAN.md decision 80, `crate::rate_limits`): ace3's `take_slot`. It
    /// doesn't wait: `Slot::Wait` says how long until a slot frees or the limit's pause ends, and
    /// the module makes no call then, but delays its task by it (`Slot::Wait` says what a backlog
    /// costs).
    /// When the core can't be reached the answer is `limit.fail_open`'s, logged at WARN; a lost
    /// lease is `Cancelled`, and a refusal (an undeclared limit, a limit that allows no call) an
    /// error.
    pub async fn take_slot(&self, limit: &RateLimit) -> Result<Slot, ModuleError> {
        let name = limit.name;
        let (reader, task) = self.rate_limit_reader(name)?;
        let request = serde_json::to_value(SlotRequest::of(limit))
            .map_err(|e| ModuleError::other(format!("rate limit {name:?}: {e}")))?;
        match reader
            .read(task, crate::rate_limits::SLOT_READ, request)
            .await
        {
            Ok(answer) => {
                let answer: SlotAnswer = serde_json::from_value(answer).map_err(|e| {
                    ModuleError::other(format!("rate limit {name:?}'s answer doesn't read: {e}"))
                })?;
                Ok(answer.slot())
            }
            Err(e @ ReadError::Unavailable { .. }) if limit.fail_open => {
                tracing::warn!(
                    rate_limit = name,
                    fail_open = true,
                    task,
                    error = &e as &dyn std::error::Error,
                    "rate limit {name}: the core couldn't be reached, so the call goes ahead without a slot"
                );
                Ok(Slot::Taken)
            }
            Err(e @ ReadError::Unavailable { .. }) => {
                tracing::warn!(
                    rate_limit = name,
                    fail_open = false,
                    task,
                    error = &e as &dyn std::error::Error,
                    "rate limit {name}: the core couldn't be reached, so the call waits a window"
                );
                Ok(Slot::Wait(limit.window))
            }
            Err(ReadError::LeaseLost(_)) => Err(ModuleError::Cancelled),
            Err(other) => {
                // the module's limit is one the core never takes: every take of it fails the same
                tracing::error!(
                    rate_limit = name,
                    task,
                    error = &other as &dyn std::error::Error,
                    "rate limit {name}: the core refused the take"
                );
                Err(ModuleError::Other(other.into()))
            }
        }
    }

    /// Holds back every process's slots of rate limit `name` for `pause` from now, by the database's
    /// clock: ace3's `pause`, for a vendor's 429 and its `Retry-After`, which the module caps first.
    /// A pause under a millisecond or past `MAX_PAUSE` is taken as that bound, logged at WARN.
    /// The latest pause holds, a shorter one too. A pause the core didn't record is logged, never
    /// returned, as ace3's: it means only that the other processes are refused by the vendor too.
    pub async fn pause_rate_limit(&self, name: &str, pause: Duration) {
        let (reader, task) = match self.rate_limit_reader(name) {
            Ok(found) => found,
            Err(e) => {
                tracing::error!(rate_limit = name, "rate limit {name}: no pause: {e}");
                return;
            }
        };
        // A vendor's Retry-After of 0, a date already past, or one far off still pauses everyone,
        // for as long as the core takes, rather than being refused and pausing no one.
        let asked = pause;
        let pause = asked.clamp(MIN_PAUSE, MAX_PAUSE);
        if pause != asked {
            tracing::warn!(
                rate_limit = name,
                task,
                asked_seconds = asked.as_secs_f64(),
                pause_seconds = pause.as_secs_f64(),
                "rate limit {name}: a pause of {:.3} seconds is out of bounds, so it is {:.3}",
                asked.as_secs_f64(),
                pause.as_secs_f64()
            );
        }
        let request = PauseRequest {
            name: name.to_owned(),
            pause_seconds: pause.as_secs_f64(),
        };
        let request = match serde_json::to_value(&request) {
            Ok(request) => request,
            Err(e) => {
                tracing::error!(rate_limit = name, "rate limit {name}: no pause: {e}");
                return;
            }
        };
        match reader
            .read(task, crate::rate_limits::PAUSE_READ, request)
            .await
        {
            Ok(_) => {}
            // the core logs the pause it recorded, at INFO
            Err(e @ (ReadError::Unavailable { .. } | ReadError::LeaseLost(_))) => {
                tracing::warn!(
                    rate_limit = name,
                    task,
                    error = &e as &dyn std::error::Error,
                    "rate limit {name}: the core didn't record the pause of {:.0} seconds",
                    pause.as_secs_f64()
                );
            }
            Err(e) => {
                tracing::error!(
                    rate_limit = name,
                    task,
                    error = &e as &dyn std::error::Error,
                    "rate limit {name}: the core refused the pause of {:.0} seconds",
                    pause.as_secs_f64()
                );
            }
        }
    }

    /// The reader and task for a root-cache call, once the module opted into
    /// `Module::USES_ROOT_CACHE`.
    fn root_cache_reader(&self) -> Result<(&dyn Reader, i64), ModuleError> {
        if !self.uses_root_cache {
            return Err(ModuleError::other(
                "this module doesn't declare Module::USES_ROOT_CACHE",
            ));
        }
        match (&self.reader, self.task) {
            (Some(reader), Some(task)) => Ok((reader.as_ref(), task)),
            _ => Err(ModuleError::other(
                "root cache needs a task leased through the lease API",
            )),
        }
    }

    /// Atomically checks the root-scoped cache for `key` (scoped to this root and module) or
    /// acquires a single-flight in-flight claim lasting `claim_ttl` (`crate::root_cache`).
    ///
    /// Returns `RootCacheClaim::Hit` if a live answer is stored, `RootCacheClaim::InFlight` if
    /// another task in the same root holds a live claim, or `RootCacheClaim::Claimed` when this
    /// task owns the claim. If the claiming task ends without calling `root_cache_put`, the core
    /// releases the claim automatically.
    pub async fn root_cache_claim(
        &self,
        key: &str,
        claim_ttl: Duration,
    ) -> Result<RootCacheClaim, ModuleError> {
        let (reader, task) = self.root_cache_reader()?;
        let request = serde_json::to_value(ClaimRequest {
            key: key.to_owned(),
            claim_ttl_seconds: claim_ttl.as_secs_f64(),
        })
        .map_err(|e| ModuleError::other(format!("root cache claim {key:?}: {e}")))?;
        match reader.read(task, CLAIM_READ, request).await {
            Ok(answer) => {
                let answer: ClaimAnswer = serde_json::from_value(answer).map_err(|e| {
                    tracing::error!(
                        root_cache_key = key,
                        task,
                        error = %e,
                        "root cache claim answer failed to deserialize"
                    );
                    ModuleError::other(format!("root cache claim answer doesn't read: {e}"))
                })?;
                Ok(answer.into_claim())
            }
            Err(ReadError::LeaseLost(_)) => Err(ModuleError::Cancelled),
            Err(e @ ReadError::Unavailable { .. }) => {
                tracing::warn!(
                    root_cache_key = key,
                    task,
                    error = &e as &dyn std::error::Error,
                    "root cache claim failed because the core is unavailable"
                );
                Err(ModuleError::Unavailable(e.into()))
            }
            Err(other) => {
                tracing::error!(
                    root_cache_key = key,
                    task,
                    error = &other as &dyn std::error::Error,
                    "root cache claim was refused by the core"
                );
                Err(ModuleError::Other(other.into()))
            }
        }
    }

    /// Stores a short-lived JSON `value` under `(root, module, key)` for `ttl` and clears any
    /// in-flight claim on that key (`crate::root_cache`).
    pub async fn root_cache_put(
        &self,
        key: &str,
        value: &serde_json::Value,
        ttl: Duration,
    ) -> Result<(), ModuleError> {
        let (reader, task) = self.root_cache_reader()?;
        let request = serde_json::to_value(PutRequest {
            key: key.to_owned(),
            value: value.clone(),
            ttl_seconds: ttl.as_secs_f64(),
        })
        .map_err(|e| ModuleError::other(format!("root cache put {key:?}: {e}")))?;
        match reader.read(task, PUT_READ, request).await {
            Ok(answer) => {
                let _: PutAnswer = serde_json::from_value(answer).map_err(|e| {
                    tracing::error!(
                        root_cache_key = key,
                        task,
                        error = %e,
                        "root cache put answer failed to deserialize"
                    );
                    ModuleError::other(format!("root cache put answer doesn't read: {e}"))
                })?;
                Ok(())
            }
            Err(ReadError::LeaseLost(_)) => Err(ModuleError::Cancelled),
            Err(e @ ReadError::Unavailable { .. }) => {
                tracing::warn!(
                    root_cache_key = key,
                    task,
                    error = &e as &dyn std::error::Error,
                    "root cache put failed because the core is unavailable"
                );
                Err(ModuleError::Unavailable(e.into()))
            }
            Err(other) => {
                tracing::error!(
                    root_cache_key = key,
                    task,
                    error = &other as &dyn std::error::Error,
                    "root cache put was refused by the core"
                );
                Err(ModuleError::Other(other.into()))
            }
        }
    }

    /// Releases this task's unfulfilled in-flight claim for `key`, returning true if a claim was
    /// released (`crate::root_cache`). Never removes a stored answer or another task's claim.
    pub async fn root_cache_release(&self, key: &str) -> Result<bool, ModuleError> {
        let (reader, task) = self.root_cache_reader()?;
        let request = serde_json::to_value(ReleaseRequest {
            key: key.to_owned(),
        })
        .map_err(|e| ModuleError::other(format!("root cache release {key:?}: {e}")))?;
        match reader.read(task, RELEASE_READ, request).await {
            Ok(answer) => {
                let answer: ReleaseAnswer = serde_json::from_value(answer).map_err(|e| {
                    tracing::error!(
                        root_cache_key = key,
                        task,
                        error = %e,
                        "root cache release answer failed to deserialize"
                    );
                    ModuleError::other(format!("root cache release answer doesn't read: {e}"))
                })?;
                Ok(answer.released)
            }
            Err(ReadError::LeaseLost(_)) => Err(ModuleError::Cancelled),
            Err(e @ ReadError::Unavailable { .. }) => {
                tracing::warn!(
                    root_cache_key = key,
                    task,
                    error = &e as &dyn std::error::Error,
                    "root cache release failed because the core is unavailable"
                );
                Err(ModuleError::Unavailable(e.into()))
            }
            Err(other) => {
                tracing::error!(
                    root_cache_key = key,
                    task,
                    error = &other as &dyn std::error::Error,
                    "root cache release was refused by the core"
                );
                Err(ModuleError::Other(other.into()))
            }
        }
    }

    /// The lists the core sent with the task. Only those the module declared are kept.
    pub fn with_lists(mut self, lists: Vec<WireList>) -> Self {
        for list in lists {
            if let Some(slot) = self.lists.get_mut(list.name.as_str()) {
                *slot = List::from_wire(list);
            }
        }
        self
    }

    /// An analyst-edited list the module declared in `Module::LISTS`, as it was when the task was
    /// leased. A list with no entries is empty, not missing.
    pub fn list(&self, spec: &ListSpec) -> Result<&List, ModuleError> {
        self.lists.get(spec.name).ok_or_else(|| {
            ModuleError::other(format!(
                "list {:?} isn't declared in the module's LISTS",
                spec.name
            ))
        })
    }

    /// The store the task's output files go to.
    pub fn with_file_store(mut self, store: Arc<dyn FileStore>) -> Self {
        self.files = Some(store);
        self
    }

    /// Sets the deadline `timeout` from now.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.deadline = Instant::now() + timeout;
        self
    }

    /// Keeps only the secrets the module declares.
    pub fn with_secrets(mut self, secrets: &Secrets) -> Self {
        self.secrets = secrets.only(self.declared_secrets);
        self
    }

    /// The shared connections bound to the module's slots (`crate::connections`), each holding its
    /// own secrets and no others.
    pub fn with_connections(mut self, connections: crate::connections::Connections) -> Self {
        self.connections = connections;
        self
    }

    pub fn with_cancel(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// Sets the time the task treats as now, for a run with a fixed clock.
    pub fn with_now(mut self, now: DateTime<Utc>) -> Self {
        self.now = now;
        self
    }

    pub fn with_delayed(mut self, delayed: DelayedRun) -> Self {
        self.delayed = Some(delayed);
        self
    }

    /// The YARA rules that matched below the observable, for a module that runs last.
    pub fn with_yara_rules_below(mut self, rules: Vec<String>) -> Self {
        self.yara_rules_below = rules;
        self
    }

    /// What the core says matched in the file and below it (`Module::RUNS_LAST`), as ace3's
    /// `execute_final_analysis` could look. Empty for any other module.
    pub fn yara_rules_below(&self) -> &[String] {
        &self.yara_rules_below
    }

    /// Marks the task as running contained (PLAN.md 2.18): its process can't start a thread,
    /// so a module skips what would, such as a library's watchdog thread.
    pub fn with_contained(mut self, contained: bool) -> Self {
        self.contained = contained;
        self
    }

    /// True when the task's process is contained and can't start a thread or a process.
    pub fn is_contained(&self) -> bool {
        self.contained
    }

    /// The component the task runs as, when it isn't the module itself: a named instance of it
    /// from the site overlay (PLAN.md 2.23), whose name its monitor records then carry.
    pub fn with_component(mut self, component: impl Into<String>) -> Self {
        self.component = component.into();
        self
    }

    /// The component the task runs as: the module's name, or its named instance's.
    pub fn component(&self) -> &str {
        &self.component
    }

    /// The task's id in the queue, which its span carries (PLAN.md 2.22).
    pub fn with_task_id(mut self, task: i64) -> Self {
        self.task = Some(task);
        self
    }

    pub fn task_id(&self) -> Option<i64> {
        self.task
    }

    pub fn with_carrying_email(mut self, email: CarryingEmail) -> Self {
        self.carrying_email = email;
        self
    }

    /// The email that carried the observable, for a module that reads it.
    pub fn carrying_email(&self) -> &CarryingEmail {
        &self.carrying_email
    }

    /// The root (alert) the observable is in.
    pub fn root(&self) -> Uuid {
        self.root
    }

    pub fn observable(&self) -> &Observable {
        &self.observable
    }

    /// Writes a monitor record (`crate::monitor`): ace3's `emit_monitor(path, value)`, for what an
    /// operator watches rather than reads in one task's log, such as a lookup that gave up after
    /// its delays or a vendor's rate limit that paused every process. The record carries the task's
    /// root, task id, component (the module's name, or its named instance's) as `module`, and
    /// observable. `path` names what is monitored, ace3's dotted `category.name`, and `value` is
    /// what it is now, written as JSON on one line.
    pub fn monitor(&self, path: &str, value: serde_json::Value) {
        crate::monitor::write_task_record(
            path,
            &value,
            crate::monitor::TaskIds {
                root: Some(&self.root),
                task: self.task,
                module: Some(&self.component),
                observable: Some(&self.observable),
            },
        );
    }

    /// The input file, or an error when the observable isn't a file.
    pub fn input_file(&self) -> Result<&InputFile, ModuleError> {
        self.observable.file.as_ref().ok_or_else(|| {
            ModuleError::other(format!("{} is not a file observable", self.observable))
        })
    }

    pub fn settings(&self) -> &S {
        &self.settings
    }

    /// A secret the module declared in `Module::SECRETS`.
    pub fn secret(&self, name: &str) -> Result<&Secret, ModuleError> {
        if !self.declared_secrets.contains(&name) {
            return Err(ModuleError::UndeclaredSecret(name.to_owned()));
        }
        self.secrets
            .0
            .get(name)
            .ok_or_else(|| ModuleError::MissingSecret(name.to_owned()))
    }

    /// The connection bound to the module's slot `slot` (`Module::CONNECTIONS`), whose settings are
    /// also its settings block's `slot` key.
    pub fn connection(&self, slot: &str) -> Option<&crate::connections::Connection> {
        self.connections.get(slot)
    }

    /// The secret that fills `role` of the connection bound to `slot`: `MissingSecret`, named
    /// `<slot>.<role>`, when no connection is bound there, it names no secret for the role, or its
    /// pool couldn't resolve it.
    pub fn connection_secret(&self, slot: &str, role: &str) -> Result<&Secret, ModuleError> {
        self.connections
            .secret(slot, role)
            .ok_or_else(|| ModuleError::MissingSecret(format!("{slot}.{role}")))
    }

    /// True once the task is cancelled. Blocking code polls this.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// `Err(Cancelled)` once the task is cancelled, for `?` in a loop.
    pub fn check_cancelled(&self) -> Result<(), ModuleError> {
        if self.is_cancelled() {
            Err(ModuleError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Completes when the task is cancelled, for `tokio::select!` in async code.
    pub async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    /// The token itself, to hand to a library call that takes one.
    pub fn cancel_token(&self) -> &CancellationToken {
        &self.cancel
    }

    /// How long the task has before its deadline.
    pub fn time_left(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// The time the task treats as now. Use it instead of the system clock, so a test can fix it.
    pub fn now(&self) -> DateTime<Utc> {
        self.now
    }

    /// Set when the task is running again after the module asked for a delay.
    pub fn delayed(&self) -> Option<&DelayedRun> {
        self.delayed.as_ref()
    }

    /// The state the module left in its last `Delay`, read as `T`.
    pub fn delay_state<T: DeserializeOwned>(&self) -> Result<Option<T>, ModuleError> {
        self.delayed
            .as_ref()
            .map(|delayed| serde_json::from_value(delayed.state.clone()))
            .transpose()
            .map_err(|e| ModuleError::other(format!("unreadable delay state: {e}")))
    }

    /// Stores a new file at `path` inside the alert, such as
    /// `evil.zip.extracted/docs/invoice.doc`, and returns the record to add to the result. An
    /// absolute path or one with a `.` or `..` part fails before anything is stored.
    ///
    /// `role` is what the module made it, such as `FileRole::EMAIL_ATTACHMENT`, when it knows: the
    /// record gets the role and the `yara_meta` tag `type=<role>` built from it, which YARA rules
    /// scan by.
    pub fn write_file(
        &self,
        path: &str,
        bytes: &[u8],
        role: impl Into<Option<FileRole>>,
    ) -> Result<NewFile, FileOutputError> {
        self.write_file_from(path, &mut &bytes[..], role)
    }

    /// `write_file` for bytes that come from a reader, such as an archive member.
    pub fn write_file_from(
        &self,
        path: &str,
        reader: &mut dyn Read,
        role: impl Into<Option<FileRole>>,
    ) -> Result<NewFile, FileOutputError> {
        let store = self.files.as_deref().ok_or(FileOutputError::NoStore)?;
        write_file(store, path, reader, role.into())
    }
}
