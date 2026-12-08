//! ace3's `JavaScriptDeobfuscationAnalyzer` (`saq/modules/file_analysis/js.py`), with its client
//! (`saq/js_deobfuscator.py`) and what its manager adds to the output
//! (`js_deobfuscator/js_deobfuscator.py`): it runs a script in js-deobfuscator's harness, node:vm
//! with webcrack, through the sandbox pool's tool runner with no network (PLAN.md 8.8, 0007
//! *Where things run*), and adds the trace the harness reconstructs, and any Blob the script made,
//! for URL extraction.
//!
//! When the script came from an HTML or HAR extraction that recorded a DOM snapshot, the module
//! stages the script and its `<script>.dom.json` sidecar in its tool scratch directory before
//! invoking the `js-deobfuscator` sandbox tool. The harness writes `deobfuscated.js` and any Blobs
//! into the tool's working directory and prints its JSON report on stdout.
//!
//! What differs from ace3:
//! - Runs directly through the sandbox tool runner (no Docker container or Celery manager), so
//!   there is no separate Celery timeout and stack frames inside the harness refer to
//!   `/opt/js-deobfuscator/harness.js` instead of `/opt/app/harness.js`.
//! - The trace's second line (`// source: <path>`) is normalized from the runner's temporary input
//!   path to the script's alert path (`file.path`), so outputs are deterministic and leak no host
//!   temporary path.
//! - ace3 skips writing a file when one is already at its path on disk; here, when the tree has a
//!   file at that path.
//! - ace3's manager reads the container's output as UTF-8 and fails on bytes that aren't; here they
//!   read as U+FFFD.
//! - ace3 adds its files as volatile observables, which ace-rs doesn't have.
//! - A file file_type tags `script.javascript` runs, as one another module tagged does. ace3 runs
//!   this module before file_type, so it never sees file_type's tag and runs only on a `.js` name
//!   or another module's tag. ace-rs keeps one observable for a file's bytes, under one of its
//!   paths (PLAN.md decision 15), where ace3 keeps one a path: a script a sandbox's report archive holds as
//!   `web_requests/<…>.js` and `extracted_scripts/<sha1>.bin` was deobfuscated in ace3 as the
//!   `.js` and skipped here as the `.bin`. Reading the bytes' own tag runs it whichever path is
//!   kept, and runs a script under any name that file_type's check (a JavaScript mime type or
//!   extension, and node parsing it) calls JavaScript, which ace3 leaves alone.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use ace_results::FileRole;
use ace_results::types::file_type::FileTypeAnalysis;
use ace_results::types::html::DomSnapshot;
use ace_results::types::scanners::JavaScriptDeobfuscationAnalysis;
use ace_results::{
    AnalysisType, ObservableKind, Relationship, RelationshipKind, ResultEnvelope, YaraMeta,
};
use ace_sdk::takes::{Case, Condition, Takes, Text};
use ace_sdk::tools::{ToolRun, ToolStatus, ToolStop};
use ace_sdk::tree::TreeView;
use ace_sdk::{Module, ModuleError, Outcome, Parser, Resources, TaskContext};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use crate::{dirname, join, text};

/// ace3's `DEOBFUSCATED_PREFIX`.
pub const DEOBFUSCATED_PREFIX: &str = "deobfuscated-";
/// The sandbox tool name in `ace_sdk::tools::SANDBOX_TOOLS` (PLAN.md 8.8).
pub const JS_DEOBFUSCATOR_TOOL: &str = "js-deobfuscator";
const JAVASCRIPT: &str = "script.javascript";
const EXTRACT_URLS: &str = "extract_urls";
/// The modules whose results hold the DOM snapshots (7.5 batch 4).
const SNAPSHOT_MODULES: &[&str] = &["html_js_extraction", "har_extraction"];

/// ace3's `analysis_module_javascript_deobfuscation` settings.
#[derive(Debug, Clone, PartialEq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct JsSettings {
    /// How long the js-deobfuscator tool may run, in seconds.
    pub scanner_timeout: u32,
    /// Retained for overlay compatibility with ace3's settings block; unused now that
    /// js-deobfuscator runs directly through the sandbox tool runner (PLAN.md 8.8).
    pub celery_timeout: u32,
}

impl Default for JsSettings {
    /// ace3's `etc/saq.default.yaml`.
    fn default() -> Self {
        JsSettings {
            scanner_timeout: 30,
            celery_timeout: 60,
        }
    }
}

/// The javascript_deobfuscation module.
pub struct JavaScriptDeobfuscationAnalyzer;

impl Module for JavaScriptDeobfuscationAnalyzer {
    const NAME: &'static str = JavaScriptDeobfuscationAnalysis::MODULE;
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
    const TOOLS: &'static [&'static str] = &[JS_DEOBFUSCATOR_TOOL];
    /// Not ace3's: see `tagged_before_file_type`.
    const DEPENDS_ON: &'static [&'static str] = &[FileTypeAnalysis::MODULE];
    const READS_TREE: bool = true;
    const READS_TREE_DETAILS: &'static [&'static str] = SNAPSHOT_MODULES;
    /// Leaves margin over `scanner_timeout` for the sandbox tool run.
    const RESOURCES: Resources = Resources {
        timeout: Duration::from_secs(120),
        memory_mb: 1024,
        cpu_seconds: 60,
    };
    type Output = JavaScriptDeobfuscationAnalysis;
    type Settings = JsSettings;

    fn init(_: &JsSettings) -> Result<Self, ModuleError> {
        Ok(JavaScriptDeobfuscationAnalyzer)
    }

    fn takes(_: &JsSettings) -> Takes {
        // a file with neither file_type's nor another module's tag, and no .js name; whether the
        // tag is file_type's own reads the bytes, which `analyze` does
        Takes::everything().and(
            Condition::Any(vec![
                Condition::yara_meta("type", JAVASCRIPT),
                Condition::Name(Text::ends_with(".js", Case::Exact)),
            ]),
            "not JavaScript",
        )
    }
}

impl Parser for JavaScriptDeobfuscationAnalyzer {
    fn analyze(
        &self,
        ctx: &TaskContext<JsSettings>,
    ) -> Result<Outcome<JavaScriptDeobfuscationAnalysis>, ModuleError> {
        let file = ctx.input_file()?;
        let has_js_tag = tagged_before_file_type(ctx)?;
        let name = file.name();
        // file_type's tag counts too: it's the bytes' own, and the file may be a script under a
        // name that isn't .js, the same bytes as a .js file elsewhere in the root (see the docs)
        if !has_js_tag && !tagged_javascript(file) && !name.ends_with(".js") {
            return Ok(Outcome::Skipped("not JavaScript".to_owned()));
        }
        if name.starts_with(DEOBFUSCATED_PREFIX) {
            return Ok(Outcome::Skipped("the module's own output".to_owned()));
        }
        if file.size == 0 {
            return Ok(Outcome::Skipped("an empty file".to_owned()));
        }
        run_tool(ctx, has_js_tag)
    }
}

/// Whether the file carries `type=script.javascript`, from any module, file_type's included.
fn tagged_javascript(file: &ace_sdk::InputFile) -> bool {
    file.yara_meta
        .iter()
        .any(|m| m.name() == "type" && m.value() == JAVASCRIPT)
}

/// Whether the script carries `type=script.javascript` from a module other than file_type, which
/// decides whether a clean run adds the tag, as ace3's does.
///
/// ace3 runs its modules on a file in its configuration's order, in which `javascript_deobfuscation`
/// comes before `file_type`, so the tag it reads is the one the file came with, from the module that
/// wrote it, and never file_type's. ace-rs runs them at once, so which lands first would be a race:
/// the module waits for file_type and leaves out a tag file_type's own test gives. A file both tag
/// is treated as file_type's; such a file is a script whose name ends in `.js`, which runs anyway.
fn tagged_before_file_type(ctx: &TaskContext<JsSettings>) -> Result<bool, ModuleError> {
    let file = ctx.input_file()?;
    let tagged = file
        .yara_meta
        .iter()
        .any(|m| m.name() == "type" && m.value() == JAVASCRIPT);
    if !tagged {
        return Ok(false);
    }
    let Some(file_type) = ctx.dependency_result::<FileTypeAnalysis>()? else {
        return Ok(true);
    };
    let data = std::fs::read(&file.local_path)?;
    Ok(!ace_mod_files::file_type::tags_javascript(
        file.path.as_str(),
        &file_type.mime,
        &data,
    ))
}

/// Runs `js-deobfuscator` through the sandbox tool runner and converts its stdout report and
/// extracted files into a `JavaScriptDeobfuscationAnalysis` result.
fn run_tool(
    ctx: &TaskContext<JsSettings>,
    has_js_tag: bool,
) -> Result<Outcome<JavaScriptDeobfuscationAnalysis>, ModuleError> {
    let file = ctx.input_file()?;
    let settings = ctx.settings();
    let (snapshot, dom_snapshot_source) = match ctx.tree() {
        Some(tree) => find_dom_snapshot(tree, file.path.as_str()),
        None => (None, None),
    };

    // When a DOM snapshot sidecar exists, stage both the script and `<script>.dom.json` in the
    // tool scratch directory so harness.js discovers the sidecar at `INPUT_PATH + '.dom.json'`.
    let mut staged: Vec<PathBuf> = Vec::new();
    let (input_path, reads) = if let Some(snapshot) = snapshot {
        let scratch = ctx
            .scratch_dir()
            .ok_or_else(|| ModuleError::other("tool scratch directory unavailable"))?;
        let script_path = scratch.join(file.name());
        std::fs::copy(&file.local_path, &script_path)?;
        staged.push(script_path.clone());
        let sidecar_path = scratch.join(format!("{}.dom.json", file.name()));
        let bytes = serde_json::to_vec(&snapshot).map_err(ModuleError::other)?;
        std::fs::write(&sidecar_path, &bytes)?;
        staged.push(sidecar_path.clone());
        (script_path.clone(), vec![script_path, sidecar_path])
    } else {
        (file.local_path.clone(), vec![file.local_path.clone()])
    };

    let input_arg = input_path.display().to_string();
    let mut run = ToolRun::new(
        JS_DEOBFUSCATOR_TOOL,
        [input_arg.as_str(), "deobfuscated.js"],
    )
    .keep_all()
    .timeout(Duration::from_secs(u64::from(settings.scanner_timeout)));
    for path in &reads {
        run = run.read(path);
    }
    let tool_result = ctx.run_tool(run);
    for path in &staged {
        if let Err(e) = std::fs::remove_file(path) {
            tracing::debug!(path = %path.display(), "removing staged js-deobfuscator input: {e}");
        }
    }
    let output = tool_result?;

    let mut result = ResultEnvelope::new(JavaScriptDeobfuscationAnalysis {
        dom_snapshot_source,
        ..Default::default()
    });
    result.analyzed.add_tag("js");
    let mut error: Option<String> = None;
    let details = &mut result.details;

    let (outputs, exit_code) = match output.status {
        ToolStatus::Exited(code) => (Some(&output.outputs), Some(code)),
        ToolStatus::Signaled(sig) => (Some(&output.outputs), Some(128 + sig)),
        ToolStatus::Stopped(ToolStop::Timeout) => {
            details.stdout = Some(String::new());
            details.stderr = Some(format!(
                "js deobfuscator timed out after {}s",
                settings.scanner_timeout
            ));
            details.exit_code = Some(-1);
            details.event_count = 0;
            (None, Some(-1))
        }
        ToolStatus::Stopped(other) => {
            let err = format!("js deobfuscator call failed: {}", other.describe());
            return Ok(done(result, Some(err)));
        }
    };

    let blob_names = if outputs.is_some() {
        read_report(
            &output.stdout,
            &output.stderr,
            exit_code,
            details,
            &mut error,
        )?
    } else {
        Vec::new()
    };

    // a parse failure proves it isn't JavaScript; a failure while it ran doesn't
    let source_parsed =
        error.is_none() || details.error_type == Some(Value::String("runtime".to_owned()));
    if details.exit_code == Some(0) && source_parsed && !has_js_tag {
        result.analyzed.add_yara_meta(meta()?);
    }
    let details = &mut result.details;
    if details.exit_code != Some(0) {
        if error.is_none() {
            error = Some(tool_failure_reason(
                "js deobfuscator",
                details.exit_code,
                details.stderr.as_deref().unwrap_or_default(),
            ));
        }
        return Ok(done(result, error));
    }
    let Some(outputs) = outputs else {
        return Ok(done(result, error));
    };
    let Some(trace_path) = outputs.get("deobfuscated.js") else {
        return Ok(done(result, error));
    };
    let trace_bytes =
        normalize_source_header(std::fs::read(trace_path)?, &input_arg, file.path.as_str());
    if trace_bytes.is_empty() || (details.event_count == 0 && error.is_none()) {
        return Ok(done(result, error));
    }
    let dir = dirname(file.path.as_str());
    let tree = ctx.tree();
    let taken = |path: &str| {
        tree.is_some_and(|t| {
            t.observables
                .iter()
                .any(|o| o.paths.iter().any(|p| p.path == path))
        })
    };
    let target = join(dir, &format!("{DEOBFUSCATED_PREFIX}{}", file.name()));
    if taken(&target) {
        return Ok(done(result, error));
    }
    let source = ace_results::ObservableRef::new(ObservableKind::File, file.sha256.to_hex());
    let mut new_file = ctx.write_file(&target, &trace_bytes, None)?;
    new_file.relationships.push(Relationship::new(
        RelationshipKind::ExtractedFrom,
        source.clone(),
    ));
    new_file
        .exclude_modules
        .push(JavaScriptDeobfuscationAnalysis::MODULE.to_owned());
    new_file.set_role(FileRole::SCRIPT_JAVASCRIPT);
    new_file.directives.push(EXTRACT_URLS.to_owned());
    result.details.extracted_files.push(target);
    result.files.push(new_file);

    add_blob_files(
        ctx,
        outputs,
        &blob_names,
        dir,
        file.name(),
        &source,
        &taken,
        &mut result,
    )?;
    Ok(done(result, error))
}

/// Replaces harness.js's `// source: <temp_input_path>` header line with `// source: <alert_path>`
/// so deobfuscated traces do not leak temporary paths and remain deterministic across runs.
fn normalize_source_header(bytes: Vec<u8>, raw_input: &str, alert_path: &str) -> Vec<u8> {
    let needle = format!("// source: {raw_input}\n");
    let replacement = format!("// source: {alert_path}\n");
    if let Ok(text) = std::str::from_utf8(&bytes)
        && text.contains(&needle)
    {
        return text.replacen(&needle, &replacement, 1).into_bytes();
    }
    bytes
}

#[allow(clippy::too_many_arguments)]
fn add_blob_files(
    ctx: &TaskContext<JsSettings>,
    outputs: &BTreeMap<String, PathBuf>,
    blob_names: &[String],
    dir: &str,
    file_name: &str,
    source: &ace_results::ObservableRef,
    taken: &dyn Fn(&str) -> bool,
    result: &mut ResultEnvelope<JavaScriptDeobfuscationAnalysis>,
) -> Result<(), ModuleError> {
    for blob in blob_names {
        let Some(blob_path) = outputs.iter().rev().find_map(|(rel, path)| {
            let base = rel.rsplit('/').next().unwrap_or(rel);
            (base == blob).then_some(path)
        }) else {
            continue;
        };
        let target = join(dir, &format!("{file_name}.{blob}"));
        if taken(&target) || result.files.iter().any(|f| f.path.as_str() == target) {
            continue;
        }
        if ace_results::AlertPath::new(&target).is_err() {
            continue;
        }
        let mut reader = std::fs::File::open(blob_path)?;
        let mut new_file = ctx.write_file_from(&target, &mut reader, None)?;
        new_file.relationships.push(Relationship::new(
            RelationshipKind::ExtractedFrom,
            source.clone(),
        ));
        new_file.directives.push(EXTRACT_URLS.to_owned());
        result.details.extracted_files.push(target);
        result.files.push(new_file);
    }
    Ok(())
}

/// `_find_dom_snapshot`: the snapshot whose files include the script, or, for a script fetched from
/// a URL, the one of the document that URL was `extracted_from`, with that document's path.
fn find_dom_snapshot(tree: &TreeView, path: &str) -> (Option<DomSnapshot>, Option<String>) {
    let snapshot_of = |path: &str| -> Option<DomSnapshot> {
        tree.results
            .iter()
            .filter(|r| SNAPSHOT_MODULES.contains(&r.module.as_str()))
            .filter_map(|r| r.details.as_ref()?.get("dom_snapshots")?.as_array())
            .flatten()
            .filter(|s| {
                s["files"]
                    .as_array()
                    .is_some_and(|files| files.iter().any(|f| f.as_str() == Some(path)))
            })
            .filter_map(|s| serde_json::from_value(s["snapshot"].clone()).ok())
            // the last one written is the file's sidecar
            .next_back()
    };
    if let Some(own) = snapshot_of(path) {
        return (Some(own), None);
    }
    // the analyses that added the script, each on a URL a document's script referenced
    let this = tree.this;
    for result in tree
        .results
        .iter()
        .filter(|r| r.added.iter().any(|a| a.observable == this))
    {
        let Some(url) = tree.observables.get(result.observable) else {
            continue;
        };
        if url.kind != ObservableKind::Url {
            continue;
        }
        for relationship in url
            .relationships
            .iter()
            .filter(|r| r.kind == RelationshipKind::ExtractedFrom)
        {
            let Some(document) = tree.observables.get(relationship.target) else {
                continue;
            };
            if document.kind != ObservableKind::File {
                continue;
            }
            for document_path in &document.paths {
                if let Some(snapshot) = snapshot_of(&document_path.path) {
                    return (Some(snapshot), Some(document_path.path.clone()));
                }
            }
        }
    }
    (None, None)
}

/// What the module reads of the tool run: stdout, stderr, the exit code, and the report
/// parsed from stdout. Returns the Blobs the report names.
fn read_report(
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    exit_code: Option<i32>,
    details: &mut JavaScriptDeobfuscationAnalysis,
    error: &mut Option<String>,
) -> Result<Vec<String>, ModuleError> {
    let stdout = text(stdout_bytes);
    details.stdout = Some(stdout.clone());
    details.stderr = Some(text(stderr_bytes));
    details.exit_code = Some(i64::from(exit_code.unwrap_or(-1)));
    // json.loads(stdout or "{}"), or the manager's stand-in
    let source = if stdout.is_empty() { "{}" } else { &stdout };
    let report = crate::json_loads(source)
        .unwrap_or_else(|| serde_json::json!({"status": "parse_error", "raw_stdout": stdout}));
    let Some(report) = report.as_object() else {
        return Err(ModuleError::other(format!(
            "'{}' object has no attribute 'get'",
            py_type(&report)
        )));
    };
    details.event_count = py_int(report.get("event_count"))?;
    details.secondary_script_count = py_int(report.get("secondary_script_count"))?;
    // js.py's `str(report["error"])`
    if let Some(reported) = report.get("error").filter(|e| truthy(e)) {
        *error = Some(py_str(reported));
    }
    details.error_type = report.get("error_type").cloned().filter(|v| !v.is_null());
    details.webcrack_status = report
        .get("webcrack_status")
        .cloned()
        .filter(|v| !v.is_null());
    details.webcrack_error = report
        .get("webcrack_error")
        .cloned()
        .filter(|v| !v.is_null());
    details.dom_snapshot = report.get("dom_snapshot").is_some_and(truthy);
    Ok(report
        .get("blob_files")
        .and_then(Value::as_array)
        .map(|blobs| {
            blobs
                .iter()
                .filter_map(|b| b.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

/// `int(value or 0)`.
fn py_int(value: Option<&Value>) -> Result<i64, ModuleError> {
    let Some(value) = value.filter(|v| truthy(v)) else {
        return Ok(0);
    };
    match value {
        Value::Bool(b) => Ok(i64::from(*b)),
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.trunc() as i64))
            .ok_or_else(|| ModuleError::other(format!("int() of {n}"))),
        Value::String(s) => ace_pycompat::pystr::strip(s)
            .replace('_', "")
            .parse::<i64>()
            .map_err(|_| {
                ModuleError::other(format!("invalid literal for int() with base 10: {s:?}"))
            }),
        other => Err(ModuleError::other(format!(
            "int() argument must be a string, a bytes-like object or a real number, not '{}'",
            py_type(other)
        ))),
    }
}

/// Python's truth of a JSON value.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// The name of a JSON value's Python type.
pub fn py_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

fn meta() -> Result<YaraMeta, ModuleError> {
    YaraMeta::new("type", JAVASCRIPT).map_err(ModuleError::other)
}

/// The result, with its error and ace3's `generate_summary`.
fn done(
    mut result: ResultEnvelope<JavaScriptDeobfuscationAnalysis>,
    error: Option<String>,
) -> Outcome<JavaScriptDeobfuscationAnalysis> {
    // a reason that is all whitespace is no reason: ace3's setter raises on one
    let error = error.filter(|e| !e.trim().is_empty());
    result.summary = summary(&result.details, error.as_deref());
    result.error = error;
    Outcome::Done(result)
}

/// ace3's `tool_failure_reason` (`saq/sandbox/runner.py`): how the scanner exited, and the last line
/// it wrote to stderr. The status is unknown when the scan brought none back.
fn tool_failure_reason(tool: &str, returncode: Option<i64>, stderr: &str) -> String {
    let mut reason = match returncode {
        None => format!("{tool} exited with an unknown status"),
        // 128 + N is a command killed by signal N, up to SIGRTMAX
        Some(code) if 128 < code && code <= 128 + 64 => {
            format!("{tool} was killed by signal {}", code - 128)
        }
        Some(code) => format!("{tool} exited with status {code}"),
    };
    if let Some(last) = ace_pycompat::pystr::splitlines(ace_pycompat::pystr::strip(stderr)).last() {
        reason.push_str(": ");
        reason.extend(last.chars().take(500));
    }
    reason
}

/// `generate_summary`, with the result's error.
pub fn summary(details: &JavaScriptDeobfuscationAnalysis, error: Option<&str>) -> Option<String> {
    if let Some(error) = error.filter(|e| !e.is_empty()) {
        return Some(format!("JavaScript Deobfuscation: failed: {error}"));
    }
    if details.exit_code != Some(0) || details.extracted_files.is_empty() {
        return None;
    }
    let mut summary = format!(
        "JavaScript Deobfuscation: extracted {} ({} events, {} secondary scripts)",
        crate::format_item_list_for_summary(&details.extracted_files),
        details.event_count,
        details.secondary_script_count,
    );
    if let Some(Value::String(status)) = &details.webcrack_status
        && status.starts_with("failed")
    {
        summary.push_str(&format!(" (webcrack {status})"));
    }
    Some(summary)
}

/// `str(value)` of a JSON value as Python's json gives it: a string as itself, anything else as
/// its JSON.
fn py_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".to_owned(),
        Value::Bool(false) => "False".to_owned(),
        Value::Null => "None".to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ints_and_truth_read_as_python_reads_them() {
        assert_eq!(py_int(None).ok(), Some(0));
        assert_eq!(py_int(Some(&json!(null))).ok(), Some(0));
        assert_eq!(py_int(Some(&json!(7))).ok(), Some(7));
        assert_eq!(py_int(Some(&json!(7.9))).ok(), Some(7));
        assert_eq!(py_int(Some(&json!(" 12 "))).ok(), Some(12));
        assert!(py_int(Some(&json!("x"))).is_err());
        assert!(py_int(Some(&json!([1]))).is_err());
        assert!(!truthy(&json!("")));
        assert!(truthy(&json!({"a": 1})));
    }

    #[test]
    fn the_summary_is_ace3s() {
        let mut details = JavaScriptDeobfuscationAnalysis {
            extracted_files: vec!["deobfuscated-a.js".to_owned()],
            exit_code: Some(0),
            event_count: 3,
            webcrack_status: Some(json!("failed: x")),
            ..Default::default()
        };
        assert_eq!(
            summary(&details, None).as_deref(),
            Some(
                "JavaScript Deobfuscation: extracted deobfuscated-a.js (3 events, 0 secondary scripts) (webcrack failed: x)"
            )
        );
        assert_eq!(
            summary(&details, Some("boom")).as_deref(),
            Some("JavaScript Deobfuscation: failed: boom")
        );
        details.exit_code = Some(1);
        assert_eq!(summary(&details, None), None);
        // a scanner that reports no error of its own: how it exited, and its last line
        assert_eq!(
            tool_failure_reason(
                "js deobfuscator",
                Some(-1),
                "a\nscanner container timed out after 30s\n"
            ),
            "js deobfuscator exited with status -1: scanner container timed out after 30s"
        );
        assert_eq!(
            tool_failure_reason("js deobfuscator", None, ""),
            "js deobfuscator exited with an unknown status"
        );
        assert_eq!(
            tool_failure_reason("js deobfuscator", Some(137), " "),
            "js deobfuscator was killed by signal 9"
        );
    }
}
