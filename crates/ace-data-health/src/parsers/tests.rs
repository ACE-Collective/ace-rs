use std::sync::Mutex;

use serde_json::json;

use super::*;
use crate::Source;

/// A platform whose definitions are lines of `field = input`, parsing `key=value` events.
#[derive(Default)]
struct Fake {
    pins: bool,
    /// (version, script) of the parser "fw"; a second one, "spare", is never seen.
    parser: Mutex<(String, String)>,
    down: Mutex<bool>,
    census: Mutex<Census>,
}

fn census_of(versions: &[(&str, u64)]) -> Census {
    let versions = versions
        .iter()
        .map(|(v, n)| ((*v).to_owned(), *n))
        .collect();
    BTreeMap::from([(
        "fw".to_owned(),
        BTreeMap::from([("net".to_owned(), versions)]),
    )])
}

fn parse(script: &str, raw: &str) -> Fields {
    let input: BTreeMap<&str, &str> = raw.split(' ').filter_map(|p| p.split_once('=')).collect();
    script
        .lines()
        .filter_map(|l| l.split_once(" = "))
        .filter_map(|(field, key)| Some((field.to_owned(), json!(input.get(key)?))))
        .collect()
}

impl Fake {
    fn new(script: &str) -> Fake {
        let fake = Fake::default();
        fake.release("1", script);
        *fake.census.lock().unwrap() = census_of(&[("1", 90)]);
        fake
    }

    fn release(&self, version: &str, script: &str) {
        *self.parser.lock().unwrap() = (version.into(), script.into());
    }
}

impl ParserProvider for Fake {
    fn platform(&self) -> &str {
        "fake"
    }

    fn behavior(&self) -> Behavior {
        Behavior {
            pins_events: self.pins,
            ..Behavior::default()
        }
    }

    fn census(&self, _now: DateTime<Utc>) -> BoxFuture<'_, Result<Census, String>> {
        Box::pin(async {
            if *self.down.lock().unwrap() {
                return Err("504".to_owned());
            }
            Ok(self.census.lock().unwrap().clone())
        })
    }

    fn inventory<'a>(
        &'a self,
        _census: &'a Remembered,
        _signatures: &'a Signatures,
        _now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Vec<Listed>, String>> {
        Box::pin(async {
            let (version, script) = self.parser.lock().unwrap().clone();
            let fw = Listed {
                name: "fw".into(),
                version,
                handle: json!(script),
                listed: true,
                ..Listed::default()
            };
            let spare = Listed {
                name: "spare".into(),
                version: "1".into(),
                listed: true,
                ..Listed::default()
            };
            Ok(vec![fw, spare])
        })
    }

    fn definition<'a>(&'a self, listed: &'a Listed) -> BoxFuture<'a, Result<Definition, String>> {
        Box::pin(async {
            let script = listed.handle.as_str().unwrap().to_owned();
            Ok(Definition {
                sha: digest(&script),
                text: script,
                ..Definition::default()
            })
        })
    }

    fn analyze(&self, _old: &Definition, _new: &Definition, diff: &[String]) -> Analysis {
        let fields = diff
            .iter()
            .skip(2)
            .filter(|l| l.starts_with(['+', '-']))
            .filter_map(|l| l[1..].split_once(" = "))
            .map(|(f, _)| (f.to_owned(), FieldChange::Changed))
            .collect();
        Analysis {
            fields,
            ..Analysis::default()
        }
    }

    fn replay<'a>(&'a self, request: ReplayRequest<'a>) -> BoxFuture<'a, Result<Replayed, String>> {
        Box::pin(async move {
            if *self.down.lock().unwrap() {
                return Err("504".to_owned());
            }
            let raw = "user=alice src=10.0.0.1";
            let mut before = parse(&request.old.text, raw);
            let mut after = parse(&request.new.text, raw);
            before.insert("noise".into(), json!(1));
            after.insert("noise".into(), json!(2));
            Ok(Replayed {
                events: vec![ReplayedEvent {
                    dataset: "traffic".into(),
                    before: Some(before),
                    after: Some(after),
                }],
                relevant: self.pins.then(BTreeSet::new),
                repinned: request.pin.cloned(),
                ..Replayed::default()
            })
        })
    }

    fn replay_field(&self, raw: &str) -> Option<String> {
        (self.pins || raw != "noise").then(|| raw.to_owned())
    }

    fn pin<'a>(
        &'a self,
        _parser: &'a str,
        repos: &'a [String],
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Option<Pin>, String>> {
        Box::pin(async move {
            Ok(Some(Pin {
                pinned_at: now,
                repos: repos.to_vec(),
                count: 9,
                events: json!([]),
            }))
        })
    }

    fn reads(&self, hunt: &Hunt, _parser: &str, repos: &[String]) -> bool {
        hunt.sources
            .iter()
            .any(|s| s.text("repo").is_some_and(|r| repos.iter().any(|x| x == r)))
    }
}

fn hunt(name: &str, repo: &str, roles: &[(&str, Role)]) -> Hunt {
    Hunt {
        name: name.into(),
        path: format!("hunts/{name}.yaml"),
        enabled: true,
        sources: vec![Source::new("s", "b").with("repo", repo)],
        roles: roles.iter().map(|(f, r)| ((*f).to_owned(), *r)).collect(),
        ..Hunt::default()
    }
}

fn signatures() -> Signatures {
    Signatures {
        hunts: vec![
            hunt(
                "service",
                "net",
                &[("user.name", Role::Match), ("source.ip", Role::Observable)],
            ),
            hunt("report", "net", &[("user.name", Role::Output)]),
            hunt("elsewhere", "proxy", &[("user.name", Role::Match)]),
        ],
        ..Signatures::default()
    }
}

const OLD: &str = "user.name = user\nsource.ip = src";
const NEW: &str = "user.full_name = user\nsource.ip = src";

fn at(hours: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap() + TimeDelta::hours(hours)
}

async fn pass(fake: &Fake, state: Value, hours: i64) -> WatchOutcome {
    watch_at(
        fake,
        state,
        &signatures(),
        &WatchOptions::default(),
        at(hours),
    )
    .await
}

#[tokio::test]
async fn a_change_is_replayed_once_and_graded_by_what_each_hunt_does_with_the_field() {
    let fake = Fake::new(OLD);
    let first = pass(&fake, Value::Null, 0).await;
    assert!(first.report.baseline && first.report.changes.is_empty());
    assert_eq!(
        (first.report.parsers_listed, first.report.parsers_watched),
        (2, 1)
    );

    fake.release("2", NEW);
    *fake.census.lock().unwrap() = census_of(&[("2", 70), ("1", 5)]);
    let second = pass(&fake, first.state, 1).await;
    let [change] = &second.report.changes[..] else {
        panic!("{:?}", second.report)
    };
    assert_eq!(
        (change.kind, change.severity),
        (ChangeKind::Updated, Severity::Warning)
    );
    assert_eq!(change.verified_by.as_deref(), Some("replay"));
    assert_eq!(
        (
            change.events_on_new_version,
            change.events_on_other_versions
        ),
        (Some(70), Some(5))
    );
    let fields = &change.replay.as_ref().unwrap().fields;
    let fields: Vec<_> = fields
        .iter()
        .map(|f| (f.field.as_str(), f.removed, f.added))
        .collect();
    assert_eq!(fields, [("user.full_name", 0, 1), ("user.name", 1, 0)]);
    let hunts: Vec<_> = change
        .hunts
        .iter()
        .map(|h| (h.name.as_str(), h.at_risk[0].role))
        .collect();
    assert_eq!(hunts, [("service", Role::Match), ("report", Role::Output)]);
    assert!(
        change
            .diff
            .as_ref()
            .unwrap()
            .contains("\n-user.name = user\n+user.full_name = user")
    );
    let json = serde_json::to_value(change).unwrap();
    assert_eq!(
        json["hunts"][0]["at_risk"][0],
        json!({"field": "user.name", "role": "match", "change": "removed"})
    );

    let third = pass(&fake, second.state, 2).await;
    assert!(third.report.changes.is_empty());

    let options = WatchOptions {
        replay: Some("fw".into()),
        ..WatchOptions::default()
    };
    let verified = watch_at(&fake, third.state.clone(), &signatures(), &options, at(3)).await;
    let verification = verified.report.verification.unwrap();
    assert_eq!(
        (verification.old_version.as_str(), verification.severity),
        ("1", Severity::Warning)
    );
    assert_eq!(verified.state, third.state);
}

#[tokio::test]
async fn without_a_replay_the_text_stands_in() {
    let fake = Fake::new(OLD);
    let first = pass(&fake, Value::Null, 0).await;
    fake.release("1", "source.ip = src");
    *fake.down.lock().unwrap() = true;
    let second = pass(&fake, first.state, 1).await;
    let [change] = &second.report.changes[..] else {
        panic!("{:?}", second.report)
    };
    assert_eq!(
        (change.kind, change.verified_by.as_deref()),
        (ChangeKind::Edited, Some("definition text"))
    );
    assert_eq!(change.replay_error.as_deref(), Some("504"));
    assert_eq!(change.changed_fields, ["user.name"]);
    assert_eq!(
        (change.repos.as_slice(), change.events_on_new_version),
        (&["net".to_owned()][..], None)
    );
    assert_eq!(change.severity, Severity::Warning);
    assert_eq!(second.report.errors, ["census failed: 504"]);
}

#[tokio::test]
async fn pinned_replays_compare_only_the_fields_that_matter() {
    let fake = Fake {
        pins: true,
        ..Fake::new(OLD)
    };
    let first = pass(&fake, Value::Null, 0).await;
    fake.release("2", NEW);
    let second = pass(&fake, first.state, 1).await;
    let replay = second.report.changes[0].replay.clone().unwrap();
    // "noise" differs on every read, and no hunt uses it
    assert_eq!(
        replay
            .fields
            .iter()
            .map(|f| f.field.as_str())
            .collect::<Vec<_>>(),
        ["user.name"]
    );
}

#[tokio::test]
async fn a_quiet_parser_stays_watched_for_a_week() {
    let fake = Fake::new(OLD);
    let first = pass(&fake, Value::Null, 0).await;
    fake.census.lock().unwrap().clear();
    let day6 = pass(&fake, first.state, 6 * 24).await;
    assert_eq!(
        (day6.report.parsers_watched, day6.report.changes.len()),
        (1, 0)
    );
    let day8 = pass(&fake, day6.state, 8 * 24).await;
    assert_eq!(
        day8.report
            .changes
            .iter()
            .map(|c| c.kind)
            .collect::<Vec<_>>(),
        [ChangeKind::Unwatched]
    );
}

#[test]
fn mentions_are_whole_field_names() {
    assert!(mentions("#event.type=x | table([user.name])", "user.name"));
    assert!(mentions("#event.type=x", "event.type"));
    assert!(!mentions("user.name_full=x other.user.name=y", "user.name"));
}
