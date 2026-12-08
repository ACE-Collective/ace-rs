//! Runs one analysis module on a fixture observable or file, without the core.
//!
//! ```text
//! let harness = Harness::<EmailAnalyzer>::with_settings(json!({"scan_inbound_only": false}))?;
//! let email = harness.sample("ace3/email/smtp.email.rfc822")?;
//! let outcome = harness.run_parser(email)?;          // checked against its schema
//! ace_testkit::assert_outcome_snapshot!(outcome);    // tests/snapshots/<test>.snap
//! ```
//!
//! Every result the harness returns has passed its type's JSON Schema and read back unchanged
//! from JSON. A module's tools run as plain processes (`ace_sdk::tools::LocalRunner`). The root uuid and the task's clock are fixed, so snapshots are stable. Output files
//! go to a store in a temporary directory, where `read_output` finds them.

pub mod dns;
pub mod ldap;
pub mod library_diff;
mod logs;
pub mod reads;
pub mod reference;
pub mod replay;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ace_results::{
    AlertPath, AnalysisType, InvalidResult, InvalidSchema, NewFile, ObservableKind, ObservableRef,
    ResultEnvelope, ResultValidator, Sha256, YaraMeta, sort_json_keys,
};
use ace_sdk::lists::{Entry as ListEntry, ListSpec, WireList};
use ace_sdk::reads::Reader;
use ace_sdk::wire::RelatedTags;
use ace_sdk::writes::WireWrite;
use ace_sdk::{
    CarryingEmail, Delay, DelayedRun, FileStore, InputFile, LocalFileStore, Lookup, Module,
    ModuleError, Observable, Outcome, Parser, Secret, Secrets, SettingsError, TaskContext,
    load_settings,
};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::Digest;
use uuid::Uuid;

#[doc(hidden)]
pub use insta as __insta;
pub use logs::{LogCapture, capture_logs};

/// The root uuid every harness task runs under.
/// The details of a `file_type` result with this description and mime type and every check
/// false but `is_email_file`, which is true for `message/rfc822`: what a module that depends on
/// file_type is sent for a file in a test that doesn't run file_type itself.
pub fn file_type_details(description: &str, mime: &str) -> Value {
    json!({
        "type": description, "mime": mime, "is_office_ext": false, "is_ole_file": false,
        "is_rtf_file": false, "is_pdf_file": false, "is_pe_file": false, "is_zip_file": false,
        "is_x509": false, "is_lnk_file": false, "is_jar_file": false,
        "is_email_file": mime == "message/rfc822", "is_office_document": false,
    })
}

pub const ROOT: Uuid = Uuid::from_u128(0x00000000_0000_4000_8000_000000000001);

/// The time a harness task treats as now: 2026-01-01T00:00:00Z.
pub fn fixed_now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_767_225_600, 0).unwrap_or_default()
}

#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    #[error("settings: {0}")]
    Settings(#[from] SettingsError),
    #[error("the module failed: {0}")]
    Module(#[from] ModuleError),
    #[error("the result fails its schema: {0}")]
    InvalidResult(#[from] InvalidResult),
    #[error(transparent)]
    InvalidSchema(#[from] InvalidSchema),
    #[error("the result doesn't read back from JSON unchanged: {0}")]
    RoundTrip(String),
    #[error("fixture: {0}")]
    Fixture(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<ace_results::differences::UnreadableList> for HarnessError {
    fn from(error: ace_results::differences::UnreadableList) -> Self {
        HarnessError::Fixture(error.to_string())
    }
}

/// One module, its settings and secrets, and a file store, ready to run tasks.
pub struct Harness<M: Module> {
    module: M,
    settings: Arc<M::Settings>,
    secrets: Secrets,
    connections: ace_sdk::Connections,
    now: DateTime<Utc>,
    // the directory goes when the harness does
    _dir: tempfile::TempDir,
    store: Arc<LocalFileStore>,
    carrying_email: CarryingEmail,
    timeout: Option<Duration>,
    lists: Vec<WireList>,
    reader: Option<Arc<dyn Reader>>,
    dependency_results: Vec<(String, Value)>,
    dependency_errors: Vec<(String, String)>,
    observables_below: Vec<ObservableRef>,
    added_by: Vec<String>,
    at_root: bool,
    directive_sources: Vec<ace_sdk::directives::SourcedDirective>,
    mode: Option<String>,
    event_time: Option<ace_sdk::wire::RootEventTime>,
    related_tags: Vec<RelatedTags>,
    tree: Option<ace_sdk::tree::TreeView>,
    scan: Option<ace_sdk::scanners::Scan>,
    typer: Option<Typer>,
}

/// What finds a file's type for a harness, as the core's type step would before the module's task
/// (PLAN.md decision 25): given the file's alert path, its bytes on disk and the type tests to make
/// (the module's `TYPE_TESTS`), its `TypeFacts`, or None for a file whose type is unknown.
/// `ace_mod_files::file_type::type_of` is the type step's own; the harness can't depend on it, so a
/// test that needs it passes it.
pub type Typer = fn(
    &str,
    &Path,
    &[&ace_sdk::takes::TypeTest],
) -> Option<ace_results::types::file_type::TypeFacts>;

impl<M: Module> Harness<M> {
    /// A harness with the module's default settings.
    pub fn new() -> Result<Self, HarnessError> {
        Harness::build(None)
    }

    /// A harness with a settings block, loaded as a site overlay's would be: unknown keys fail.
    pub fn with_settings(block: Value) -> Result<Self, HarnessError> {
        Harness::build(Some(&block))
    }

    fn build(block: Option<&Value>) -> Result<Self, HarnessError> {
        let settings: M::Settings = load_settings(block)?;
        let module = M::init(&settings)?;
        let dir = tempfile::tempdir()?;
        let store = Arc::new(LocalFileStore::new(dir.path().join("store"))?);
        Ok(Harness {
            module,
            settings: Arc::new(settings),
            secrets: Secrets::new(),
            connections: ace_sdk::Connections::new(),
            now: fixed_now(),
            _dir: dir,
            store,
            carrying_email: CarryingEmail::Absent,
            timeout: None,
            lists: Vec::new(),
            reader: None,
            dependency_results: Vec::new(),
            dependency_errors: Vec::new(),
            observables_below: Vec::new(),
            added_by: Vec::new(),
            at_root: false,
            directive_sources: Vec::new(),
            mode: None,
            event_time: None,
            related_tags: Vec::new(),
            tree: None,
            scan: None,
            typer: None,
        })
    }

    /// Types each file the harness makes with `typer`, so the module's declaration reads its type
    /// and the module gets its mime type, as in a stack. Without one a file's type is unknown.
    pub fn with_typer(mut self, typer: Typer) -> Self {
        self.typer = Some(typer);
        self
    }

    /// The task's latest scan, as the core sends it after a delay that asked for one (PLAN.md 7.7).
    pub fn scan(mut self, scan: ace_sdk::scanners::Scan) -> Self {
        self.scan = Some(scan);
        self
    }

    /// Where the harness's file store keeps the bytes stored under `sha256`, such as a scan input
    /// the module wrote.
    pub fn stored(&self, sha256: &ace_results::Sha256) -> PathBuf {
        self.store.path_of(sha256)
    }

    /// What a module that reads its carrying email is told of it.
    pub fn carrying_email(mut self, email: CarryingEmail) -> Self {
        self.carrying_email = email;
        self
    }

    /// Entries on one of the lists the module reads, as the core would send them with a task.
    pub fn list(mut self, spec: &ListSpec, entries: Vec<ListEntry>) -> Self {
        self.lists.retain(|list| list.name != spec.name);
        self.lists.push(WireList {
            name: spec.name.to_owned(),
            version: 1,
            entries,
        });
        self
    }

    /// What answers the module's reads of ACE's data (PLAN.md 7.2), such as `FakeReads`. Its tasks
    /// then run as task 1 of the queue.
    pub fn reader(mut self, reader: Arc<dyn Reader>) -> Self {
        self.reader = Some(reader);
        self
    }

    /// The details of the observable's result from a module this one depends on, as the core sends
    /// it with the task (`Module::DEPENDS_ON`).
    pub fn dependency_result(mut self, module: &str, details: Value) -> Self {
        self.dependency_results.retain(|(m, _)| m != module);
        self.dependency_results.push((module.to_owned(), details));
        self
    }

    /// Why a module this one depends on said it failed on the observable, as the core sends it
    /// with the task beside that module's details (`TaskContext::dependency_error`).
    pub fn dependency_error(mut self, module: &str, error: &str) -> Self {
        self.dependency_errors.retain(|(m, _)| m != module);
        self.dependency_errors
            .push((module.to_owned(), error.to_owned()));
        self
    }

    /// What the core finds below the observable for a module that runs last
    /// (`Module::READS_BELOW`).
    pub fn observables_below(mut self, observables: Vec<ObservableRef>) -> Self {
        self.observables_below = observables;
        self
    }

    /// The modules whose results added the observable, as the core holds them: the lease sends
    /// them to the module's declaration when it reads them, and to `analyze` only for a module that
    /// reads them (`Module::READS_ADDED_BY`), as the harness does.
    pub fn added_by(mut self, modules: &[&str]) -> Self {
        self.added_by = modules.iter().map(|m| (*m).to_owned()).collect();
        self
    }

    /// Whether the observable came with its root's submission (`takes::Condition::AtRoot`,
    /// `TaskContext::at_root`), sent as `added_by` is.
    pub fn at_root(mut self, at_root: bool) -> Self {
        self.at_root = at_root;
        self
    }

    /// Where the observable's directives came from, one source for each directive named, as the
    /// core records them (PLAN.md decision 44): the lease sends them to a declaration that reads
    /// them (`takes::Condition::DirectiveFrom`), and never to `analyze`. The observable's own
    /// directives are whatever the observable was built with; a directive named here and missing
    /// there is still sent, as the harness doesn't check the two agree.
    pub fn directive_sources(
        mut self,
        sources: &[(&str, ace_sdk::directives::DirectiveSource)],
    ) -> Self {
        self.directive_sources = sources
            .iter()
            .map(|(directive, source)| {
                ace_sdk::directives::SourcedDirective::new(*directive, *source)
            })
            .collect();
        self.directive_sources.sort();
        self
    }

    /// The root's analysis mode, as the lease sends it to a declaration that reads it. A tree's
    /// mode stands for it when this isn't set.
    pub fn mode(mut self, mode: &str) -> Self {
        self.mode = Some(mode.to_owned());
        self
    }

    /// The root's event time, as the core sends it to a module that reads it
    /// (`Module::READS_EVENT_TIME`), from the event itself.
    pub fn event_time(mut self, time: DateTime<Utc>) -> Self {
        self.event_time = Some(ace_sdk::wire::RootEventTime {
            time: Some(time),
            source: ace_sdk::wire::EventTimeSource::Event,
        });
        self
    }

    /// The root's event time with where it came from, or none.
    pub fn root_event_time(mut self, event_time: ace_sdk::wire::RootEventTime) -> Self {
        self.event_time = Some(event_time);
        self
    }

    /// The tags of an observable the analyzed one is related to, as the core sends them to a module
    /// that reads them (`Module::READS_RELATED_TAGS`).
    pub fn related_tags(mut self, observable: ObservableRef, tags: &[&str]) -> Self {
        self.related_tags.retain(|r| r.observable != observable);
        self.related_tags.push(RelatedTags {
            observable,
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        });
        self
    }

    /// The root's tree, as the core sends it to a module that walks it (`Module::READS_TREE`).
    pub fn tree(mut self, tree: ace_sdk::tree::TreeView) -> Self {
        self.tree = Some(tree);
        self
    }

    /// Puts a file of the tree where a module that reads it finds it (`Module::READS_TREE_FILES`),
    /// by its sha256, as the pool downloads it.
    pub fn tree_file(self, sha256: &str, bytes: &[u8]) -> Result<Self, HarnessError> {
        let dir = self._dir.path().join("tree_files");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(sha256), bytes)?;
        Ok(self)
    }

    /// A deadline in place of the manifest's, for a module that watches its own.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn secret(mut self, name: &str, value: &str) -> Self {
        self.secrets = self.secrets.with(name, Secret::new(value));
        self
    }

    /// Binds the module's slot `slot` to `connection` (`Module::CONNECTIONS`), as its pool gives it
    /// the connection the overlay binds there with its secrets. The connection's settings belong in
    /// the harness's settings block too, under `slot`, as the overlay puts them there.
    pub fn connection(mut self, slot: &str, connection: ace_sdk::Connection) -> Self {
        self.connections = self.connections.with(slot, connection);
        self
    }

    /// Sets the time tasks treat as now.
    pub fn at(mut self, now: DateTime<Utc>) -> Self {
        self.now = now;
        self
    }

    pub fn module(&self) -> &M {
        &self.module
    }

    /// Runs the tasks on `module` in place of the one `Module::init` built, such as one made to
    /// find a file it reads missing.
    pub fn with_module(mut self, module: M) -> Self {
        self.module = module;
        self
    }

    /// An observable that isn't a file.
    pub fn observable(&self, kind: ObservableKind, value: &str) -> Observable {
        Observable::new(kind, value)
    }

    /// A file observable whose bytes are at `local` on disk, as `alert_path` inside the alert,
    /// with these `yara_meta` tags.
    pub fn file(
        &self,
        alert_path: &str,
        local: impl AsRef<Path>,
        yara_meta: &[&str],
    ) -> Result<Observable, HarnessError> {
        let local = local.as_ref();
        let bytes = fs::read(local)
            .map_err(|e| HarnessError::Fixture(format!("{}: {e}", local.display())))?;
        let yara_meta = yara_meta
            .iter()
            .map(|tag| tag.parse::<YaraMeta>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| HarnessError::Fixture(e.to_string()))?;
        let facts = self
            .typer
            .and_then(|typer| typer(alert_path, local, M::TYPE_TESTS));
        let file = InputFile {
            path: AlertPath::new(alert_path).map_err(|e| HarnessError::Fixture(e.to_string()))?,
            sha256: sha256_of(&bytes),
            size: bytes.len() as u64,
            role: yara_meta
                .iter()
                .find_map(ace_results::FileRole::of_yara_meta),
            yara_meta,
            mime_type: facts.as_ref().map(|f| f.mime.clone()),
            facts,
            local_path: local.to_owned(),
        };
        Ok(Observable::file(file))
    }

    /// A file observable holding `bytes`, which the harness writes to its store first.
    pub fn file_bytes(
        &self,
        alert_path: &str,
        bytes: &[u8],
        yara_meta: &[&str],
    ) -> Result<Observable, HarnessError> {
        let (sha256, _) = self.store.put(&mut &bytes[..])?;
        self.file(alert_path, self.store.path_of(&sha256), yara_meta)
    }

    /// A file from the repository's sample set, by its path under `samples/`, with the path
    /// inside the alert and the meta tags `samples/manifest.json` gives it. Fails when the file's
    /// sha256 isn't the manifest's, as when a git-ignored local sample is missing.
    pub fn sample(&self, path: &str) -> Result<Observable, HarnessError> {
        let entry = sample_entry(path)?;
        let local = samples_dir().join(path);
        let observable = self.file(&entry.alert_path, &local, &entry.meta_tags_str())?;
        let actual = observable.value.as_str();
        if actual != entry.sha256 {
            return Err(HarnessError::Fixture(format!(
                "{path} has sha256 {actual}, but samples/manifest.json says {}",
                entry.sha256
            )));
        }
        Ok(observable)
    }

    /// The bytes of a file the module wrote.
    pub fn read_output(&self, file: &NewFile) -> Result<Vec<u8>, HarnessError> {
        Ok(fs::read(self.store.path_of(&file.sha256))?)
    }

    /// What the module left for its next run after `delay`, as if it had first asked for a delay
    /// `waited` ago and had now been delayed `delays` times.
    pub fn after_delay(&self, delay: &Delay, delays: u32, waited: Duration) -> DelayedRun {
        DelayedRun {
            state: delay.state.clone(),
            first_delayed_at: self.now
                - chrono::TimeDelta::from_std(waited).unwrap_or(chrono::TimeDelta::zero()),
            delays,
        }
    }

    /// What the lease would send the module's declaration (`wire::Gate`): only what it reads.
    fn gate(&self) -> ace_sdk::wire::Gate {
        let reads = M::takes(&self.settings).reads();
        ace_sdk::wire::Gate {
            mode: reads
                .mode
                .then(|| {
                    self.mode.clone().or_else(|| {
                        self.tree
                            .as_ref()
                            .and_then(|tree| tree.analysis_mode.clone())
                    })
                })
                .flatten(),
            added_by: if reads.added_by {
                self.added_by.clone()
            } else {
                Vec::new()
            },
            at_root: reads.at_root && self.at_root,
            directive_sources: if reads.directive_sources {
                self.directive_sources.clone()
            } else {
                Vec::new()
            },
        }
    }

    fn context(
        &self,
        observable: Observable,
        delayed: Option<DelayedRun>,
    ) -> TaskContext<M::Settings> {
        let ctx = TaskContext::new::<M>(ROOT, observable, self.settings.clone())
            .with_secrets(&self.secrets)
            .with_connections(self.connections.clone())
            .with_now(self.now)
            .with_file_store(self.store.clone())
            .with_carrying_email(self.carrying_email.clone())
            .with_lists(self.lists.clone())
            .with_reader(self.reader.clone())
            .with_dependency_results(self.dependency_results.clone())
            .with_dependency_errors(self.dependency_errors.clone())
            .with_observables_below(self.observables_below.clone())
            .with_added_by(self.added_by.clone())
            .with_at_root(self.at_root)
            .with_event_time(self.event_time)
            .with_gate(self.gate())
            .with_related_tags(self.related_tags.clone())
            .with_tree(self.tree.clone())
            .with_tree_files(Some(self._dir.path().join("tree_files")))
            .with_tool_runner(tool_runner::<M>())
            .with_scan(self.scan.clone());
        let ctx = match &self.reader {
            Some(_) => ctx.with_task_id(1),
            None => ctx,
        };
        let ctx = match self.timeout {
            Some(timeout) => ctx.with_timeout(timeout),
            None => ctx,
        };
        match delayed {
            Some(delayed) => ctx.with_delayed(delayed),
            None => ctx,
        }
    }
}

impl<M: Parser> Harness<M> {
    /// Runs the parser on `observable` and checks its result.
    pub fn run_parser(&self, observable: Observable) -> Result<Outcome<M::Output>, HarnessError> {
        let outcome = ace_sdk::run_parser(&self.module, &self.context(observable, None))?;
        check_outcome(outcome)
    }

    /// Runs the parser again after a delay.
    pub fn rerun_parser(
        &self,
        observable: Observable,
        delayed: DelayedRun,
    ) -> Result<Outcome<M::Output>, HarnessError> {
        let ctx = self.context(observable, Some(delayed));
        check_outcome(ace_sdk::run_parser(&self.module, &ctx)?)
    }
}

impl<M: Lookup> Harness<M> {
    /// Runs the lookup on `observable` and checks its result.
    pub async fn run_lookup(
        &self,
        observable: Observable,
    ) -> Result<Outcome<M::Output>, HarnessError> {
        Ok(self.lookup(observable, None).await?.0)
    }

    /// Runs the lookup and returns its result with what it wrote to ACE's data (`Module::WRITES`),
    /// which the core would land with its end.
    pub async fn run_lookup_writing(
        &self,
        observable: Observable,
    ) -> Result<(Outcome<M::Output>, Vec<WireWrite>), HarnessError> {
        self.lookup(observable, None).await
    }

    /// Runs the lookup again after a delay.
    pub async fn rerun_lookup(
        &self,
        observable: Observable,
        delayed: DelayedRun,
    ) -> Result<Outcome<M::Output>, HarnessError> {
        Ok(self.lookup(observable, Some(delayed)).await?.0)
    }

    /// Runs the lookup with a task directory of its own (`TaskContext::task_dir`), removed when the
    /// run ends, as a pool's is.
    async fn lookup(
        &self,
        observable: Observable,
        delayed: Option<DelayedRun>,
    ) -> Result<(Outcome<M::Output>, Vec<WireWrite>), HarnessError> {
        let task_dir = tempfile::Builder::new()
            .prefix("task-")
            .tempdir_in(self._dir.path())?;
        let ctx = self
            .context(observable, delayed)
            .with_task_dir(Some(task_dir.path().to_path_buf()));
        let outcome = check_outcome(ace_sdk::run_lookup(&self.module, &ctx).await?)?;
        Ok((outcome, ctx.take_writes()))
    }
}

/// Checks a result against its type's schema, and that it reads back from JSON unchanged.
pub fn check_result<D: AnalysisType>(result: &ResultEnvelope<D>) -> Result<(), HarnessError> {
    let json = serde_json::to_value(result).map_err(|e| HarnessError::RoundTrip(e.to_string()))?;
    ResultValidator::of::<D>()?.validate(&json)?;
    let back = ResultEnvelope::<D>::from_json(json.clone())
        .map_err(|e| HarnessError::RoundTrip(e.to_string()))?;
    let again = serde_json::to_value(&back).map_err(|e| HarnessError::RoundTrip(e.to_string()))?;
    if again != json {
        return Err(HarnessError::RoundTrip(format!(
            "wrote {json}, read back {again}"
        )));
    }
    Ok(())
}

fn check_outcome<D: AnalysisType>(outcome: Outcome<D>) -> Result<Outcome<D>, HarnessError> {
    if let Outcome::Done(result)
    | Outcome::DoneNotKept(result)
    | Outcome::DoneKeptFor(result, _)
    | Outcome::Incomplete(result) = &outcome
    {
        check_result(result)?;
    }
    Ok(outcome)
}

/// An outcome as JSON with sorted keys, for a snapshot.
pub fn snapshot_value<D: AnalysisType>(outcome: &Outcome<D>) -> Value {
    let value = match outcome {
        Outcome::Done(result) => json!({
            "outcome": "done",
            "result": serde_json::to_value(result)
                .unwrap_or_else(|e| json!({"unserializable": e.to_string()})),
        }),
        Outcome::Delay(delay) => json!({
            "outcome": "delay",
            "run_after_seconds": delay.run_after.as_secs_f64(),
            "timeout_seconds": delay.timeout.as_secs_f64(),
            "state": delay.state,
        }),
        Outcome::DoneNotKept(result) => json!({
            "outcome": "done_not_kept",
            "result": serde_json::to_value(result)
                .unwrap_or_else(|e| json!({"unserializable": e.to_string()})),
        }),
        Outcome::DoneKeptFor(result, ttl) => json!({
            "outcome": "done_kept_for",
            "kept_for_seconds": ttl.as_secs_f64(),
            "result": serde_json::to_value(result)
                .unwrap_or_else(|e| json!({"unserializable": e.to_string()})),
        }),
        Outcome::Incomplete(result) => json!({
            "outcome": "incomplete",
            "result": serde_json::to_value(result)
                .unwrap_or_else(|e| json!({"unserializable": e.to_string()})),
        }),
        Outcome::Skipped(reason) => json!({"outcome": "skipped", "reason": reason}),
    };
    sort_json_keys(value)
}

/// A runner of `M`'s tools as plain processes, the sandbox image's at their paths, which the dev
/// container has (PLAN.md 7.5 batch 10). None for a module that runs none. Each task gets its own,
/// so each counts its runs from none.
fn tool_runner<M: Module>() -> Option<Arc<dyn ace_sdk::tools::ToolRunner>> {
    if M::TOOLS.is_empty() {
        return None;
    }
    let runner = ace_sdk::tools::LocalRunner::new(ace_sdk::tools::SANDBOX_TOOLS, M::TOOLS)
        .expect("a directory for the tools' runs");
    Some(Arc::new(runner))
}

/// Snapshots an outcome with insta, in the calling crate's `snapshots` directory.
#[macro_export]
macro_rules! assert_outcome_snapshot {
    ($outcome:expr) => {
        $crate::__insta::assert_json_snapshot!($crate::snapshot_value(&$outcome))
    };
    ($name:expr, $outcome:expr) => {
        $crate::__insta::assert_json_snapshot!($name, $crate::snapshot_value(&$outcome))
    };
}

/// Checks that `crates/ace-gui/tests/fixtures/<name>.json`, in the running test's workspace, is this
/// outcome's result, as JSON, so the
/// GUI's analysis views are drawn from what the module writes (PLAN.md 5.8 and 5.9). With
/// `ACE_RS_WRITE_FIXTURES=1` it writes the fixture first. Panics unless the outcome is a result and
/// the fixture matches it.
pub fn check_view_fixture<D: AnalysisType>(name: &str, outcome: &Outcome<D>) {
    let Outcome::Done(result) = outcome else {
        panic!("the view fixture {name} needs a result");
    };
    let path = workspace_dir()
        .join("crates/ace-gui/tests/fixtures")
        .join(format!("{name}.json"));
    let written = serde_json::to_string_pretty(&result.to_raw().expect("serializes"))
        .expect("serializes")
        + "\n";
    if std::env::var_os("ACE_RS_WRITE_FIXTURES").is_some() {
        fs::create_dir_all(path.parent().expect("a directory")).expect("makes it");
        fs::write(&path, &written).expect("writes the fixture");
    }
    // as values, since a workspace build may give serde_json `preserve_order`, which orders the text
    let fixture: Value = serde_json::from_str(
        &fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("the view fixture {} reads: {e}", path.display())),
    )
    .expect("JSON");
    let written: Value = serde_json::from_str(&written).expect("JSON");
    assert!(
        fixture == written,
        "{} isn't this module's result; ACE_RS_WRITE_FIXTURES=1 writes it",
        path.display()
    );
}

/// What `f` returns, and how many bytes this process read from files and sockets while it ran
/// (Linux's `rchar`, which counts every `read` and `pread` and not a mapping's page faults): for a
/// test that a module leaves a big file, such as libmagic's database, unread.
pub fn bytes_read_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let rchar = || {
        let io = fs::read_to_string("/proc/self/io").expect("/proc/self/io reads");
        io.lines()
            .find_map(|line| line.strip_prefix("rchar: "))
            .and_then(|n| n.parse::<u64>().ok())
            .expect("/proc/self/io has rchar")
    };
    let before = rchar();
    let value = f();
    (value, rchar() - before)
}

/// The directory of the crate whose test is running, read from `CARGO_MANIFEST_DIR` when the test
/// runs, for finding its fixtures and the workspace's samples. `env!` would fix the path when the
/// test compiled, and Cargo doesn't rebuild a test whose sources are older than its binary when
/// only that path changed: a second checkout built into a target directory a first one used would
/// read the first one's fixtures (#56). Cargo, nextest and llvm-cov set it for every test they run,
/// so a test run another way fails here rather than read a stale path.
pub fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .expect("CARGO_MANIFEST_DIR is set: run the test through cargo or nextest")
}

/// The root of the running test's workspace: the nearest directory at or above `manifest_dir()`
/// whose `Cargo.toml` has a `[workspace]` table. Panics when there is none.
pub fn workspace_dir() -> PathBuf {
    let dir = manifest_dir();
    workspace_of(&dir).unwrap_or_else(|| {
        panic!(
            "no Cargo.toml with [workspace] at or above {}",
            dir.display()
        )
    })
}

fn workspace_of(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|toml| toml.lines().any(|line| line.trim() == "[workspace]"))
        })
        .map(Path::to_path_buf)
}

/// The `samples/` directory of the running test's workspace.
pub fn samples_dir() -> PathBuf {
    workspace_dir().join("samples")
}

/// Times `test` and the type step with and without it, printing each input's median and range over
/// 21 runs to stderr: the measurement PLAN.md decisions 74 to 76 record, which a module's ignored
/// test runs in a release build (`cargo test --release ... -- --ignored --nocapture`). Each input is
/// `len` bytes: 8 MiB for decisions 74 and 75, of which a bounded test reads the first
/// `TypeTest::BOUND`, and `TypeTest::BOUND` itself for a test that takes a larger file unread, as
/// decision 76's does. The inputs, in order: zeros, xorshift bytes, repeated HTML text, repeated
/// `Content-Type: text/html` lines, one `content-type:` line, and repeated `data:` fields that
/// aren't data URLs, the last added with decision 76. Each input's first call is timed on its own,
/// before the 21: it holds any one-time setup the test does on the first input that reaches it,
/// such as compiling a regex, which a type step pays once, in its task's own process. `typer` is
/// the type step (`ace_mod_files::file_type::type_of`), timed on the same bytes written to a file,
/// which includes reading it.
pub fn time_type_test(test: &'static ace_sdk::takes::TypeTest, typer: Typer, len: usize) {
    fn time(name: &str, f: impl Fn() -> bool) {
        let mut runs: Vec<u128> = (0..21)
            .map(|_| {
                let start = std::time::Instant::now();
                std::hint::black_box(f());
                start.elapsed().as_micros()
            })
            .collect();
        runs.sort_unstable();
        eprintln!(
            "{name}: median {} us, {} to {} us",
            runs[10], runs[0], runs[20]
        );
    }
    fn repeated(line: &[u8], len: usize) -> Vec<u8> {
        line.iter().copied().cycle().take(len).collect()
    }
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let random = (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()[0]
        })
        .collect();
    let mut long_line = b"content-type:".to_vec();
    long_line.resize(len, b'a');
    let inputs: [(&str, Vec<u8>); 6] = [
        ("zeros", vec![0; len]),
        ("random", random),
        (
            "text",
            repeated(
                b"<p class=\"body\">The quick brown fox jumps over the lazy dog.</p>\n",
                len,
            ),
        ),
        (
            "headers",
            repeated(b"Content-Type: text/html; charset=\"utf-8\"\r\n", len),
        ),
        ("long_line", long_line),
        (
            "fields",
            repeated(b"data: {\"type\": \"text/plain\"}; size: 12,\n", len),
        ),
    ];
    let dir = tempfile::tempdir().expect("a temporary directory");
    for (name, data) in &inputs {
        let start = std::time::Instant::now();
        let held = (test.test)(data);
        eprintln!(
            "{}: {name} {held}, first call {} us",
            test.name,
            start.elapsed().as_micros()
        );
        time(&format!("{} on {name}", test.name), || {
            (test.test)(std::hint::black_box(data))
        });
        let path = dir.path().join(name);
        std::fs::write(&path, data).expect("the input writes");
        time(&format!("type step on {name}, without it"), || {
            typer(name, &path, &[]).is_some()
        });
        time(&format!("type step on {name}, with it"), || {
            typer(name, &path, &[test]).is_some()
        });
    }
}

/// Every file under `dir`, at any depth; none when `dir` isn't there, as `samples/local/` in a clone
/// that hasn't gathered it.
pub fn files_under(dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, files);
            } else {
                files.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(dir, &mut files);
    files
}

/// What `compiled_in_manifest_dirs` read and found.
#[derive(Debug)]
pub struct ManifestDirScan {
    /// Every `.rs` file it read, so a caller can check the scan reached its sources.
    pub sources: Vec<PathBuf>,
    /// `path:line` of each use of `CARGO_MANIFEST_DIR` read with `env!` or `option_env!`, outside
    /// a comment line.
    pub uses: Vec<String>,
}

/// The `.rs` files under `root`'s `dirs` that read `CARGO_MANIFEST_DIR` with `env!` or
/// `option_env!` (the needle matches the end of both), which fix the path when the crate compiles. Cargo doesn't rebuild a test whose sources are older than its
/// binary when only that path changed, so a second checkout sharing a target directory would read
/// the first one's fixtures (#56). A test reads it with `manifest_dir()` instead. A site's
/// workspace runs the same rule over its own directories (#60).
pub fn compiled_in_manifest_dirs(root: &Path, dirs: &[&str]) -> io::Result<ManifestDirScan> {
    let sources: Vec<PathBuf> = dirs
        .iter()
        .flat_map(|dir| files_under(&root.join(dir)))
        .filter(|file| file.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    // split, so this file doesn't match itself
    let needle = concat!("env", "!(\"CARGO_MANIFEST_DIR\")");
    let mut uses = Vec::new();
    for file in &sources {
        let source = fs::read_to_string(file)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?;
        for (at, _) in source.match_indices(needle) {
            let line_start = source[..at].rfind('\n').map_or(0, |i| i + 1);
            if source[line_start..at].trim_start().starts_with("//") {
                continue;
            }
            let line = source[..at].matches('\n').count() + 1;
            uses.push(format!("{}:{line}", file.display()));
        }
    }
    Ok(ManifestDirScan { sources, uses })
}

/// Fails, naming each use, when a source under `root`'s `dirs` reads `CARGO_MANIFEST_DIR` as
/// compiled (`compiled_in_manifest_dirs`), or when the scan didn't read `must_read`, a source
/// relative to `root`, so a wrong root or directory list can't pass on an empty scan.
#[track_caller]
pub fn assert_no_compiled_in_manifest_dirs(root: &Path, dirs: &[&str], must_read: &Path) {
    let scan = compiled_in_manifest_dirs(root, dirs).expect("reading the workspace's sources");
    let expected = root.join(must_read);
    assert!(
        scan.sources.contains(&expected),
        "the scan of {dirs:?} under {} didn't read {}",
        root.display(),
        expected.display()
    );
    assert!(
        scan.uses.is_empty(),
        "these read CARGO_MANIFEST_DIR as compiled, not as the test runs; use \
         ace_testkit::manifest_dir():\n{}",
        scan.uses.join("\n")
    );
}

/// Fails, naming each one, when a test file of the crate at `manifest_dir` isn't declared in its
/// `tests/main.rs`. A crate that sets `autotests = false` builds `tests/main.rs` alone (AGENTS.md,
/// *Testing*), so a file it doesn't declare is never built and its tests never run. A test file
/// is a `tests/<name>.rs` or a `tests/<name>/mod.rs`; it is declared by a line that starts
/// `mod <name>;` or `pub mod <name>;`, so a declaration in a comment or a nested module doesn't
/// count. A crate's test program calls it as
/// `ace_testkit::assert_test_files_declared(&ace_testkit::manifest_dir())`.
#[track_caller]
pub fn assert_test_files_declared(manifest_dir: &Path) {
    let tests = manifest_dir.join("tests");
    let main = fs::read_to_string(tests.join("main.rs"))
        .unwrap_or_else(|e| panic!("reading {}: {e}", tests.join("main.rs").display()));
    let declared: Vec<&str> = main
        .lines()
        .filter_map(|line| {
            let line = line.strip_prefix("pub ").unwrap_or(line);
            line.strip_prefix("mod ")?.trim_end().strip_suffix(';')
        })
        .map(str::trim)
        .collect();
    let mut entries: Vec<PathBuf> = fs::read_dir(&tests)
        .unwrap_or_else(|e| panic!("reading {}: {e}", tests.display()))
        .map(|entry| entry.expect("a directory entry of tests/").path())
        .collect();
    entries.sort();
    let mut undeclared = Vec::new();
    for path in entries {
        let (name, file) = if path.extension().is_some_and(|ext| ext == "rs") {
            (path.file_stem(), path.file_name().map(PathBuf::from))
        } else if path.join("mod.rs").is_file() {
            (
                path.file_name(),
                path.file_name().map(|dir| Path::new(dir).join("mod.rs")),
            )
        } else {
            continue;
        };
        let name = name
            .and_then(|n| n.to_str())
            .expect("a UTF-8 test file name");
        let file = file.expect("a file name");
        if name != "main" && !declared.contains(&name) {
            undeclared.push(format!(
                "tests/main.rs doesn't declare tests/{}",
                file.display()
            ));
        }
    }
    assert!(undeclared.is_empty(), "{}", undeclared.join("\n"));
}

/// Every file of the sample set, `samples/` with its git-ignored `local/` where this clone has it,
/// and of the reference dumps' fixtures (`tools/ace3/dumps/fixtures`), both in the running test's
/// workspace: what a test that a type test
/// is a superset of its module's own check walks.
pub fn sample_and_fixture_files() -> Vec<PathBuf> {
    let mut files = files_under(&samples_dir());
    files.extend(files_under(
        &workspace_dir().join("tools/ace3/dumps/fixtures"),
    ));
    files
}

#[derive(serde::Deserialize)]
struct SampleManifest {
    samples: Vec<SampleEntry>,
}

#[derive(serde::Deserialize)]
struct SampleEntry {
    path: String,
    sha256: String,
    alert_path: String,
    meta_tags: Vec<String>,
}

impl SampleEntry {
    fn meta_tags_str(&self) -> Vec<&str> {
        self.meta_tags.iter().map(String::as_str).collect()
    }
}

fn sample_entry(path: &str) -> Result<SampleEntry, HarnessError> {
    let manifest_path = samples_dir().join("manifest.json");
    let text = fs::read_to_string(&manifest_path)
        .map_err(|e| HarnessError::Fixture(format!("{}: {e}", manifest_path.display())))?;
    let manifest: SampleManifest = serde_json::from_str(&text)
        .map_err(|e| HarnessError::Fixture(format!("samples/manifest.json: {e}")))?;
    manifest
        .samples
        .into_iter()
        .find(|entry| entry.path == path)
        .ok_or_else(|| HarnessError::Fixture(format!("{path} isn't in samples/manifest.json")))
}

fn sha256_of(bytes: &[u8]) -> Sha256 {
    Sha256(sha2::Sha256::digest(bytes).into())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// No source in the workspace finds a file through `CARGO_MANIFEST_DIR` read with `env!` or
    /// `option_env!` (`compiled_in_manifest_dirs` says why). A test reads it with
    /// `manifest_dir()`, or `std::env::var_os` in a crate without ace-testkit. #42's test covers
    /// the build scripts.
    #[test]
    fn tests_find_their_files_when_they_run() {
        super::assert_no_compiled_in_manifest_dirs(
            &super::workspace_dir(),
            &["crates", "vendor", "tools"],
            Path::new("crates/ace-testkit/src/lib.rs"),
        );
    }

    #[test]
    fn the_scan_reports_a_compiled_in_use_and_skips_a_commented_one() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let src = root.path().join("crates/a/src");
        std::fs::create_dir_all(&src).expect("creating the source directory");
        let needle = concat!("env", "!(\"CARGO_MANIFEST_DIR\")");
        std::fs::write(
            src.join("used.rs"),
            format!(
                "fn a() {{}}\n\nconst DIR: &str = {needle};\nconst AGAIN: &str = {needle};\n\
                 const MAYBE: Option<&str> = option_{needle};\n"
            ),
        )
        .expect("writing used.rs");
        std::fs::write(
            src.join("commented.rs"),
            format!("    // const DIR: &str = {needle};\n"),
        )
        .expect("writing commented.rs");
        std::fs::write(src.join("notes.txt"), needle).expect("writing notes.txt");

        let scan = super::compiled_in_manifest_dirs(root.path(), &["crates", "tools"])
            .expect("reading the sources");

        assert_eq!(scan.sources.len(), 2, "{:?}", scan.sources);
        let used = src.join("used.rs");
        assert_eq!(
            scan.uses,
            [3, 4, 5].map(|line| format!("{}:{line}", used.display()))
        );
    }

    #[test]
    #[should_panic(expected = "didn't read")]
    fn a_scan_that_misses_its_source_fails() {
        let root = tempfile::tempdir().expect("a temporary directory");
        super::assert_no_compiled_in_manifest_dirs(
            root.path(),
            &["crates"],
            Path::new("crates/a/src/lib.rs"),
        );
    }

    #[test]
    fn the_workspace_is_found_from_a_crate_and_below_it() {
        let crate_dir = super::manifest_dir();
        let root = crate_dir
            .parent()
            .and_then(Path::parent)
            .expect("crates/ace-testkit has a grandparent");
        assert_eq!(super::workspace_dir(), root);
        assert_eq!(
            super::workspace_of(&crate_dir.join("src")).as_deref(),
            Some(root)
        );
        assert!(root.join("samples/manifest.json").is_file());
    }

    #[test]
    fn a_directory_outside_any_workspace_has_none() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        assert_eq!(super::workspace_of(dir.path()), None);
    }

    /// A crate directory whose `tests/` holds `main.rs` with `main` and each of `files`, written
    /// empty, with the directories their paths name.
    fn crate_with_tests(main: &str, files: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let tests = dir.path().join("tests");
        std::fs::create_dir_all(&tests).expect("creating tests/");
        std::fs::write(tests.join("main.rs"), main).expect("writing tests/main.rs");
        for file in files {
            let path = tests.join(file);
            std::fs::create_dir_all(path.parent().expect("a parent"))
                .expect("creating its directory");
            std::fs::write(&path, "").expect("writing a test file");
        }
        dir
    }

    #[test]
    fn test_files_pass_when_main_declares_each() {
        let dir = crate_with_tests(
            "//! The tests.\n\nmod a;\npub mod b;\n#[cfg(unix)]\nmod c;\n",
            &[
                "a.rs",
                "b.rs",
                "c/mod.rs",
                "c/inner.rs",
                "fixtures/data.json",
            ],
        );
        super::assert_test_files_declared(dir.path());
    }

    #[test]
    #[should_panic(expected = "tests/main.rs doesn't declare tests/b.rs")]
    fn a_test_file_main_doesnt_declare_fails_naming_it() {
        let dir = crate_with_tests("mod a;\n", &["a.rs", "b.rs"]);
        super::assert_test_files_declared(dir.path());
    }

    #[test]
    #[should_panic(expected = "tests/main.rs doesn't declare tests/c/mod.rs")]
    fn a_directory_with_mod_rs_counts_as_a_test_file() {
        let dir = crate_with_tests("mod a;\n", &["a.rs", "c/mod.rs"]);
        super::assert_test_files_declared(dir.path());
    }

    /// Only a declaration at the start of a line declares the file: one in a comment, a string or
    /// a nested module isn't the test program's.
    #[test]
    #[should_panic(expected = "tests/main.rs doesn't declare tests/b.rs")]
    fn a_declaration_not_at_the_start_of_a_line_doesnt_count() {
        let dir = crate_with_tests(
            "mod a;\n// mod b;\nmod nested {\n    mod b;\n}\n",
            &["a.rs", "b.rs"],
        );
        super::assert_test_files_declared(dir.path());
    }

    /// The message names every undeclared file, not only the first one found.
    #[test]
    #[should_panic(expected = "tests/b.rs\ntests/main.rs doesn't declare tests/c.rs")]
    fn every_undeclared_test_file_is_named() {
        let dir = crate_with_tests("mod a;\n", &["a.rs", "c.rs", "b.rs"]);
        super::assert_test_files_declared(dir.path());
    }

    #[test]
    #[should_panic(expected = "tests/main.rs")]
    fn a_crate_without_tests_main_fails() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        super::assert_test_files_declared(dir.path());
    }
}
