//! The task process's side of the supervisor (PLAN.md 2.17): what a parser pool's binary runs
//! in its `task` mode.
//!
//! It reads a `TaskRequest` from stdin, builds the one module the request names, contains itself,
//! runs the module on one thread and writes the task's end as JSON to stdout, with how long the
//! module's `analyze` took (`crate::modules::TimedEnd`, PLAN.md 3.6). Its exit code is one of the
//! supervisor's (`EXIT_DONE`, `EXIT_SETUP`, `EXIT_MODULE`).
//!
//! The module is built before containment, so its setup, such as loading a ruleset or reading
//! libmagic's database, can read files the contained process can't. It is built from the request's
//! settings block, which the supervisor loaded and built the same module from when the pool
//! started, and from nothing else in the request: `Module::init` takes its settings only. No
//! other module of the pool is built, so a task pays for its own module's setup and holds only
//! what its own module read.
//!
//! The request is read before the module is built, because it names the module. It was always
//! read and parsed before containment; what the module does with the task's input still comes
//! after. The observable types the site's types file added come with it, from the supervisor's
//! merge of the file, and are merged before the rest is parsed, since the task's observable may be
//! of one of them (PLAN.md decision 66).
//!
//! Its logging is set up first, before the module is built, so its setup's lines are logged too:
//! each event a line of JSON on stderr, which the supervisor logs again (`crate::task_log`).

use std::io::{Read, Write};
use std::process::ExitCode;
use std::sync::Arc;

use ace_sdk::wire::TaskEnd;
use ace_sdk::{Component, LocalFileStore, Manifest, Secrets};
use tokio_util::sync::CancellationToken;

use crate::containment::{ContainmentMode, contain, contain_lambda};
use crate::modules::{Registry, Run};
use crate::supervisor::{EXIT_MODULE, EXIT_SETUP, TaskRequest};
use crate::tools::SocketRunner;
use ace_sdk::tools::ToolRunner;

fn setup_failed(why: impl std::fmt::Display) -> ExitCode {
    eprintln!("setup failed: {why}");
    exit(EXIT_SETUP)
}

fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(u8::MAX))
}

/// The secrets a task process gives its module: those `manifest` declares and no others
/// (PLAN.md 2.24), or why they can't be read. It is asked once, for the task's own module.
pub type TaskSecrets<'a> = &'a dyn Fn(&Manifest) -> Result<Secrets, String>;

/// Merges the observable types the request carries (`TaskRequest::observable_types`) into this
/// process's, so it has the types its supervisor had when it wrote the request. They come from the
/// supervisor's own merge, so an entry refused here is a bug, logged at ERROR.
fn merge_types(request: &[u8]) {
    #[derive(serde::Deserialize)]
    struct Types {
        #[serde(default)]
        observable_types: std::collections::BTreeMap<String, ace_results::FileType>,
    }
    // a request that doesn't read fails the whole request's parse next, which says why
    let Ok(types) = serde_json::from_slice::<Types>(request) else {
        return;
    };
    let merged = ace_results::merge_file_types(&types.observable_types);
    for (name, why) in &merged.refused {
        tracing::error!(r#type = %name, "an observable type the supervisor handed is left out: {why}");
    }
}

/// Runs one task in this process, contained, and returns the process's exit code. Of
/// `registry`'s modules it builds the one the request on stdin names, with the request's
/// settings and what `secrets` gives for it.
pub fn main(registry: &Registry, secrets: TaskSecrets<'_>) -> ExitCode {
    crate::telemetry::init_task_process();
    let mut bytes = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut bytes) {
        return setup_failed(format!("reading the request: {e}"));
    }
    // the supervisor's types first, since the task's observable may be of a type only they have
    merge_types(&bytes);
    let request: TaskRequest = match serde_json::from_slice(&bytes) {
        Ok(request) => request,
        Err(e) => return setup_failed(format!("the request doesn't read: {e}")),
    };
    let unknown = || setup_failed(format!("this pool doesn't run {}", request.task.module));
    let Some(manifest) = registry.manifest(&request.module) else {
        return unknown();
    };
    let component = Component {
        key: request.task.module.clone(),
        settings: request.settings.clone(),
        ..Component::of(manifest)
    };
    let secrets = match secrets(&manifest) {
        Ok(secrets) => secrets,
        Err(e) => return setup_failed(e),
    };
    let modules = match registry.build(std::slice::from_ref(&component), &secrets) {
        Ok(modules) => modules,
        Err(e) => return setup_failed(e),
    };
    // a lookup isn't run in a task process
    let Some(parser) = modules.parser(&request.task.module) else {
        return unknown();
    };
    let outputs = match LocalFileStore::new(&request.outputs) {
        Ok(outputs) => Arc::new(outputs),
        Err(e) => return setup_failed(format!("the output directory: {e}")),
    };
    // the supervisor's socket for the module's tools, taken before containment
    let tools: Option<Arc<dyn ToolRunner>> = match &request.tools {
        Some(scratch) => match SocketRunner::from_fd(scratch.clone()) {
            Ok(runner) => Some(Arc::new(runner)),
            Err(e) => return setup_failed(format!("the tool socket: {e}")),
        },
        None => None,
    };
    // Plain stderr lines relayed by the supervisor (`crate::task_log`), not module log events.
    match request.containment {
        ContainmentMode::Full => match contain(&request.profile) {
            Ok(contained) => eprintln!("contained: {contained:?}"),
            Err(e) => return setup_failed(format!("containment: {e}")),
        },
        ContainmentMode::Lambda => match contain_lambda(&request.profile) {
            Ok(()) => eprintln!("contained: lambda"),
            Err(e) => return setup_failed(format!("containment: {e}")),
        },
    }
    let timed = parser.run(Run {
        task: &request.task,
        input: request.input.as_deref(),
        email_parts: &request.email_parts,
        tree_files: request.tree_files.as_deref(),
        outputs,
        // the supervisor kills the process instead
        cancel: CancellationToken::new(),
        contained: true,
        // a parser declares no reads
        reader: None,
        tools,
        scan_output: request.scan_output.as_deref(),
        // a parser's tools have its scratch directory
        task_dir: None,
    });
    let reply = match serde_json::to_vec(&timed) {
        Ok(reply) => reply,
        Err(e) => return setup_failed(format!("the reply doesn't serialize: {e}")),
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_all(&reply).and_then(|()| stdout.flush()) {
        eprintln!("writing the reply: {e}");
        return exit(EXIT_SETUP);
    }
    match timed.end {
        TaskEnd::Failed { .. } | TaskEnd::Unavailable { .. } => exit(EXIT_MODULE),
        _ => ExitCode::SUCCESS,
    }
}
