//! A probe of whether ace-rs's containment (`crates/ace-pool/src/containment.rs`) works on the
//! machine it runs on, built to run as a Lambda function. Each invocation returns a JSON report.
//!
//! The steps that change the process run in children, so a refusal or a kill can't take the
//! handler down. A child is this binary run again (`/proc/self/exe child <name>`), not a bare
//! fork: the handler runs tokio's threads, and a forked copy of a threaded process may inherit a
//! lock some other thread held. An exec'd child also starts with one thread, which `contain()`
//! requires, as ace-rs's own task processes do.
//!
//! - `containment-probe`: as a Lambda function when `AWS_LAMBDA_RUNTIME_API` is set, and otherwise
//!   prints one report and exits.
//! - `containment-probe child <name>`: one child's steps, as JSON lines on stdout (`children.rs`,
//!   and `remaining.rs` for what's left where Lambda refuses the containment).

mod children;
mod environment;
mod remaining;
mod report;
mod seccomp;

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

/// Invocations this process has served, counting this one: above 1 means a warm start.
static INVOCATIONS: AtomicU64 = AtomicU64::new(0);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let [mode, name, ..] = args.as_slice()
        && mode == "child"
    {
        // before anything starts a thread
        std::process::exit(children::run(name));
    }
    if std::env::var_os("AWS_LAMBDA_RUNTIME_API").is_some() {
        if let Err(e) = serve() {
            // the whole chain: a runtime API failure's own text is only "client error (Connect)"
            eprintln!("containment-probe: {}", report::failed_with(&*e));
            std::process::exit(1);
        }
        return;
    }
    let report = probe(None);
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("a Value serializes")
    );
}

fn serve() -> Result<(), lambda_runtime::Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(lambda_runtime::run(lambda_runtime::service_fn(
        |event: lambda_runtime::LambdaEvent<Value>| async move {
            let request_id = event.context.request_id.clone();
            // The children are processes and the waits are bounded, so blocking this thread
            // for them holds nothing else up: the runtime serves one invocation at a time.
            Ok::<Value, lambda_runtime::Error>(probe(Some(request_id)))
        },
    )))
}

fn probe(request_id: Option<String>) -> Value {
    let invocation = INVOCATIONS.fetch_add(1, Ordering::SeqCst) + 1;
    json!({
        "probe": {
            "version": env!("CARGO_PKG_VERSION"),
            "request_id": request_id,
            "pid": std::process::id(),
            "invocations_in_this_process": invocation,
            "ace_pool_linked": cfg!(feature = "ace-pool"),
        },
        "environment": environment::report(request_id.as_deref()),
        "landlock_abi": environment::landlock_abi(),
        "children": {
            "steps": children::spawn("steps"),
            "listener": children::spawn("listener"),
            "contain": children::spawn("contain"),
        },
        // what's left where the containment above is refused (remaining.rs)
        "remaining": {
            "limits": children::spawn("limits"),
            "namespaces": children::spawn("namespaces"),
            "ptrace": children::spawn("ptrace"),
            "exposure": children::spawn("exposure"),
        },
    })
}
