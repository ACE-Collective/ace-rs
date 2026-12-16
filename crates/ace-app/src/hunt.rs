//! `ace hunt execute TYPE:NAME`: ace3's `ace hunt execute`, one hunt run once by hand, for an author
//! trying a hunt against its data source before it goes on the schedule.
//!
//! It starts as `ace hunter` does (`hunter::prepare`): the hunter's configuration (`ACE_RS_HUNTER`), the
//! overlay, and the secrets of the connections the hunter takes, so it runs where the hunter's
//! credentials are. It loads the hunts of TYPE from their rule directories and runs the one NAME
//! names through the same search, correlation and processing a scheduled run takes
//! (`Hunter::execute`), whether the hunt is enabled or not, for any instance type, with no
//! suppression. It prints each submission's description, as ace3 does, with `--details` its
//! observables, tags and pivot links, and with `--events` the events it holds.
//!
//! Nothing it does is one of the hunt's runs: it writes no state, so the hunter's next run of the
//! hunt searches the window it would have searched anyway. It reaches Postgres and the bucket only
//! with `--submit-alerts-local`, which makes each submission an alert (`Service::submit_hunt`),
//! stamped as the hunt's, as ace3's `--submit-alerts-local` does, with no dedup key, as ace3's.
//!
//! Where it differs from ace3's: NAME is a hunt's name, or the one name containing it, ignoring case,
//! where ace3 runs the first hunt whose name contains it, so a NAME two hunts contain is refused
//! instead of running whichever loaded first. A window left out is the hunt's time range up to now,
//! where ace3 starts a full coverage hunt at the end it stored. ace3's `--submit-alerts HOST` and
//! `--query-result-file` aren't here yet; its `hunt verify`, `hunt list` and `hunt list-types` are
//! `ace signatures check` and the `hunt` router's list.
//!
//! A site's tests replay its recorded runs through [`describe`] and compare the text with ace3's
//! output, which has the same form.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ace_hunt::query::{Submission, isoformat};
use ace_hunt::{Hunt, HuntType};
use anyhow::{Context, Result, bail};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use clap::Subcommand;
use serde_json::Value as Json;
use tokio_util::sync::CancellationToken;

use crate::App;
use crate::hunter::Hunter;

#[derive(Subcommand)]
pub enum HuntCommand {
    /// Execute a hunt with the given parameters, once, by hand: its state is left alone, so its
    /// schedule is too.
    Execute(ExecuteArgs),
}

#[derive(clap::Args)]
pub struct ExecuteArgs {
    /// The hunt, as TYPE:NAME: a hunt type the hunter's configuration has rule directories for,
    /// and the hunt's name, or a part of one hunt's name, ignoring case.
    pub hunt: String,
    /// Optional start time, MM/DD/YYYY:HH:MM:SS. Defaults to the hunt's time range before now.
    #[arg(short = 's', long)]
    pub start_time: Option<String>,
    /// Optional end time, MM/DD/YYYY:HH:MM:SS. Defaults to now.
    #[arg(short = 'e', long)]
    pub end_time: Option<String>,
    /// Optional time zone for the start and end times, such as America/New_York. Defaults to UTC.
    #[arg(short = 'z', long)]
    pub timezone: Option<String>,
    /// Output each submission's events.
    #[arg(short = 'v', long)]
    pub events: bool,
    /// Store each submission's events as a JSON file in this directory, with a manifest of them.
    #[arg(long)]
    pub json_dir: Option<PathBuf>,
    /// Include each submission's observables, tags and pivot links in the output.
    #[arg(short = 'd', long)]
    pub details: bool,
    /// Submit each submission as an alert to this node (Postgres and the bucket).
    #[arg(long)]
    pub submit_alerts_local: bool,
}

pub fn run(app: &App, command: HuntCommand) -> Result<ExitCode> {
    let HuntCommand::Execute(args) = command;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let code = runtime.block_on(execute(app, args));
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    code
}

async fn execute(app: &App, args: ExecuteArgs) -> Result<ExitCode> {
    let (kind, name) = args
        .hunt
        .split_once(':')
        .context("the hunt is TYPE:NAME, such as splunk:my_hunt")?;
    let timezone = match &args.timezone {
        None => chrono_tz::UTC,
        Some(name) => name
            .parse::<chrono_tz::Tz>()
            .map_err(|e| anyhow::anyhow!("time zone {name}: {e}"))?,
    };
    let start = args
        .start_time
        .as_deref()
        .map(|t| parse_time(t, timezone))
        .transpose()?;
    let end = args
        .end_time
        .as_deref()
        .map(|t| parse_time(t, timezone))
        .transpose()?;

    let (config, overlay, hunter) = crate::hunter::prepare(app)?;
    let Some(hunt_type) = app.hunt_types().iter().find(|t| t.name() == kind) else {
        bail!("invalid hunt type {kind}: this binary has no such hunt type");
    };
    if !config.rule_dirs.contains_key(kind) {
        bail!("invalid hunt type {kind}: the hunter's configuration has no rule_dirs for it");
    }
    let hunt = find_hunt(&hunter, hunt_type.as_ref(), name)?;
    let version = crate::hunter::signature_version(&config.signatures);

    let stop = CancellationToken::new();
    let stopping = stop.clone();
    tokio::spawn(async move {
        crate::serve::wait_for_stop().await;
        stopping.cancel();
    });
    let tick = hunter
        .execute(&hunt, start, end, &version, Utc::now(), &stop)
        .await;
    if let Some(why) = &tick.skipped {
        bail!("hunt {} can't run: {why}", hunt.config.name);
    }
    if let Some(e) = &tick.error {
        bail!("hunt {} failed: {e}", hunt.config.name);
    }
    if let Some(window) = &tick.window {
        eprintln!(
            "hunt {} searched {} to {}: {} submissions{}",
            hunt.config.name,
            isoformat(&window.start),
            isoformat(&window.end),
            tick.processed.submissions.len(),
            if tick.processed.discarded {
                " (its correlation discarded them)"
            } else {
                ""
            },
        );
    }

    let mut out = String::new();
    for submission in &tick.processed.submissions {
        describe(&mut out, submission, args.details, args.events);
    }
    print!("{out}");
    if let Some(dir) = &args.json_dir {
        write_json_dir(dir, &tick.processed.submissions)?;
    }
    if args.submit_alerts_local {
        submit(app, &overlay, &hunt, &tick.processed.submissions).await?;
    }
    Ok(ExitCode::SUCCESS)
}

/// ace3's absolute time spec, `MM/DD/YYYY:HH:MM:SS`, in `timezone`.
pub fn parse_time(text: &str, timezone: chrono_tz::Tz) -> Result<DateTime<Utc>> {
    let naive = NaiveDateTime::parse_from_str(text, "%m/%d/%Y:%H:%M:%S")
        .with_context(|| format!("time {text}: it's MM/DD/YYYY:HH:MM:SS"))?;
    match timezone.from_local_datetime(&naive) {
        chrono::LocalResult::Single(t) => Ok(t.with_timezone(&Utc)),
        chrono::LocalResult::Ambiguous(..) => {
            bail!("time {text} happens twice in {timezone}; give it in UTC")
        }
        chrono::LocalResult::None => bail!("time {text} doesn't happen in {timezone}"),
    }
}

/// The hunt of `kind` that `name` names: the one named `name`, ignoring case, or else the one whose
/// name contains it. Hunt files that didn't load are named when none matches, since one may be it.
fn find_hunt(hunter: &Hunter, kind: &dyn HuntType, name: &str) -> Result<Hunt> {
    let mut hunts = Vec::new();
    let mut failed = Vec::new();
    for loaded in hunter.load(kind) {
        match loaded.result {
            Ok(hunt) => hunts.push(hunt),
            Err(e) => failed.push(format!("{}: {e}", loaded.path.display())),
        }
    }
    match pick(&hunts, name) {
        Ok(hunt) => Ok(hunts.swap_remove(hunt)),
        Err(e) => {
            for failure in &failed {
                eprintln!("a hunt didn't load: {failure}");
            }
            Err(anyhow::anyhow!(
                "{e} ({} {} hunts loaded)",
                hunts.len(),
                kind.name()
            ))
        }
    }
}

/// The index of the hunt `name` names in `hunts`, or why there's none.
pub fn pick(hunts: &[Hunt], name: &str) -> Result<usize, String> {
    let wanted = name.to_lowercase();
    if let Some(i) = hunts
        .iter()
        .position(|h| h.config.name.to_lowercase() == wanted)
    {
        return Ok(i);
    }
    let matching: Vec<usize> = hunts
        .iter()
        .enumerate()
        .filter(|(_, h)| h.config.name.to_lowercase().contains(&wanted))
        .map(|(i, _)| i)
        .collect();
    match matching.as_slice() {
        [i] => Ok(*i),
        [] => Err(format!("unknown hunt {name}")),
        several => Err(format!(
            "{name} is in the names of {} hunts, so it names none of them: {}",
            several.len(),
            several
                .iter()
                .map(|i| hunts[*i].config.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// One submission as ace3's `ace hunt execute` prints it: its description, then with `details` a
/// line for each observable, tag and pivot link, and with `events` its events between `BEGIN
/// EVENTS` and `END EVENTS`.
pub fn describe(out: &mut String, submission: &Submission, details: bool, events: bool) {
    out.push_str(&format!("{}\n", submission.description));
    if details {
        // a row's files come after the row's observables, where ace3's root has them
        let file_line = |out: &mut String, at: usize| {
            for f in submission.files.iter().filter(|f| f.position == at) {
                out.push_str(&format!(
                    "\t(*) {} - {}",
                    match &f.display_type {
                        Some(shown) => format!("{shown} (file)"),
                        None => "file".to_owned(),
                    },
                    f.file_name
                ));
                if !f.tags.is_empty() {
                    out.push_str(&format!(" tags [{}]", f.tags.join(",")));
                }
                if !f.directives.is_empty() {
                    out.push_str(&format!(" direc [{}]", f.directives.join(",")));
                }
                out.push('\n');
            }
        };
        for (at, o) in submission.observables.iter().enumerate() {
            file_line(out, at);
            out.push_str(&format!("\t(*) {} - {}", display_type(o), display_value(o)));
            if let Some(time) = &o.time {
                out.push_str(&format!(" - {}", python_str(time)));
            }
            if !o.tags.is_empty() {
                out.push_str(&format!(" tags [{}]", o.tags.join(",")));
            }
            if !o.directives.is_empty() {
                out.push_str(&format!(" direc [{}]", o.directives.join(",")));
            }
            if !o.relationships.is_empty() {
                let rels: Vec<String> = o
                    .relationships
                    .iter()
                    .map(|r| format!("{} -> {}:{}", r.kind, r.target.kind, r.target.value))
                    .collect();
                out.push_str(&format!(" rels [{}]", rels.join(",")));
            }
            out.push('\n');
        }
        file_line(out, submission.observables.len());
        for tag in &submission.tags {
            out.push_str(&format!("\t(+) {tag}\n"));
        }
        for link in &submission.pivot_links {
            out.push_str(&format!("\t🔗 pivot ({})[{}]\n", link.url, link.text));
        }
    }
    if events {
        out.push_str("BEGIN EVENTS\n");
        for event in events_of(submission) {
            out.push_str(&format!("{}\n", pretty(&sorted(event))));
        }
        out.push_str("END EVENTS\n");
    }
}

/// ace3's `Observable.display_type`: the mapping's display type, else the type's default one
/// (`default_display_type` in the observable types), each followed by the type, else the type.
fn display_type(o: &ace_hunt::query::observable::Observable) -> String {
    let default = o
        .kind
        .parse::<ace_results::ObservableKind>()
        .ok()
        .and_then(|kind| kind.default_display_type().map(str::to_owned));
    match o.display_type.clone().or(default) {
        Some(shown) => format!("{shown} ({})", o.kind),
        None => o.kind.clone(),
    }
}

/// ace3's `Observable.display_value`: the mapping's display value followed by the value, else the
/// value.
fn display_value(o: &ace_hunt::query::observable::Observable) -> String {
    match &o.display_value {
        Some(shown) => format!("{shown} ({})", o.value),
        None => o.value.clone(),
    }
}

/// Python's `str()` of an aware datetime: a space between date and time, and microseconds, six
/// digits, only when there are any.
pub fn python_str(time: &DateTime<Utc>) -> String {
    if time.timestamp_subsec_micros() == 0 {
        time.format("%Y-%m-%d %H:%M:%S+00:00").to_string()
    } else {
        time.format("%Y-%m-%d %H:%M:%S%.6f+00:00").to_string()
    }
}

/// The events a query hunt keeps in a submission's details.
fn events_of(submission: &Submission) -> Vec<&Json> {
    submission
        .details
        .get("events")
        .and_then(Json::as_array)
        .map(|events| events.iter().collect())
        .unwrap_or_default()
}

/// `value` with every object's keys in order, as Python's `sort_keys=True`.
fn sorted(value: &Json) -> Json {
    match value {
        Json::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Json::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), sorted(&map[k])))
                    .collect(),
            )
        }
        Json::Array(items) => Json::Array(items.iter().map(sorted).collect()),
        other => other.clone(),
    }
}

/// JSON indented by one space and escaped to ASCII, as Python's `json.dumps(indent=True)`.
fn pretty(value: &Json) -> String {
    use serde::Serialize as _;
    let mut bytes = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut bytes, formatter);
    if let Err(e) = value.serialize(&mut serializer) {
        // a Value has nothing that fails to serialize, so this is a bug's message, not a lost event
        return format!("(the event didn't serialize: {e})");
    }
    ascii(&String::from_utf8(bytes).unwrap_or_default())
}

/// JSON text with every character past ASCII written `\uXXXX`, a UTF-16 surrogate pair past the
/// BMP, as Python's `json.dumps` writes it by default (`ensure_ascii=True`). Outside ASCII is only
/// ever inside a string, so the text stays the same JSON.
fn ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Python's `json.dump(value, fp)`: one line, with `, ` and `: ` between items and ASCII only.
fn python_compact(value: &Json) -> Result<String> {
    use serde::Serialize as _;
    struct Python;
    impl serde_json::ser::Formatter for Python {
        fn begin_array_value<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                writer.write_all(b", ")
            }
        }
        fn begin_object_key<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                writer.write_all(b", ")
            }
        }
        fn begin_object_value<W: ?Sized + std::io::Write>(
            &mut self,
            writer: &mut W,
        ) -> std::io::Result<()> {
            writer.write_all(b": ")
        }
    }
    let mut bytes = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut bytes, Python,
    ))?;
    Ok(ascii(&String::from_utf8(bytes)?))
}

/// ace3's `--json-dir`: each submission's events as `<n>.json`, and a line `<n> = <description>` in
/// `manifest` for each.
fn write_json_dir(dir: &Path, submissions: &[Submission]) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("{}", dir.display()))?;
    let mut manifest = String::new();
    for (i, submission) in submissions.iter().enumerate() {
        let path = dir.join(format!("{i}.json"));
        let events = python_compact(&Json::Array(
            events_of(submission).into_iter().cloned().collect(),
        ))?;
        std::fs::write(&path, events).with_context(|| format!("{}", path.display()))?;
        manifest.push_str(&format!("{i} = {}\n", submission.description));
    }
    let path = dir.join("manifest");
    let mut previous = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("{}", path.display())),
    };
    // appended, as ace3 appends
    previous.push_str(&manifest);
    std::fs::write(&path, previous).with_context(|| format!("{}", path.display()))?;
    Ok(())
}

/// Makes each submission an alert, as the hunter's component, stamped as the hunt's.
async fn submit(
    app: &App,
    overlay: &ace_sdk::Overlay,
    hunt: &Hunt,
    submissions: &[Submission],
) -> Result<()> {
    use ace_core::db::{Db, DbConfig};

    let db = Db::connect(&DbConfig::from_env("ace-hunt")?)
        .await
        .context("connecting to Postgres")?;
    crate::database::verify_startup(&db, &["hunts"]).await?;
    let bucket = crate::cli::submitting_bucket(&db, "ace-rs-hunt-cache").await?;
    let service = crate::cli::submitting_service(app, overlay, db)?;
    let actor = ace_service::Actor::Internal {
        id: ace_service::Component::new("hunter")?,
    };
    for submission in submissions {
        let root = service
            .submit_hunt(
                &actor,
                &bucket,
                &hunt.config.kind,
                &hunt.config.name,
                &crate::hunter::hunt_submission(submission),
            )
            .await
            .with_context(|| format!("submitting {}", submission.description))?;
        tracing::info!(hunt = %hunt.config.name, root = %root, "submitted a hand run's alert");
        eprintln!("alert {root}: {}", submission.description);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
