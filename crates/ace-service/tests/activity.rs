use std::collections::BTreeMap;

use ace_service::activity::{
    Attribute, Change, Definition, DefinitionError, Definitions, Field, Input, Outcome, Reason,
};
use serde_json::{Value, json};

fn hunt() -> Value {
    json!({
        "hunt_metadata": {"uuid": "scheduled-upload"},
        "events": [{
            "host": "worker.example.org",
            "account": "Uploader",
            "process": "upload --batch",
            "destination": "store.example.org",
            "event_time": "2026-07-06T13:00:00Z"
        }]
    })
}

fn input(details: &Value) -> Input<'_> {
    Input {
        details,
        version: 1,
        warnings: &[],
    }
}

#[test]
fn exact_repeat_keeps_failed_checks_separate() {
    let prior = hunt();
    let current = hunt();
    let result = Definitions::default().compare(
        Input {
            warnings: &["account lookup failed"],
            ..input(&prior)
        },
        Input {
            warnings: &["signature check failed"],
            ..input(&current)
        },
    );
    assert_eq!(result.outcome, Outcome::Exact);
    assert_eq!(result.current_warnings, ["signature check failed"]);
    assert_eq!(result.prior_warnings, ["account lookup failed"]);
}

fn changed(field: &'static str, prior: &str, current: &str) -> Change {
    Change {
        field,
        prior: Attribute::Text(prior.into()),
        current: Attribute::Text(current.into()),
    }
}

#[test]
fn changes_keep_field_boundaries_and_values_in_field_order() {
    let mut prior = hunt();
    prior["events"][0]["account"] = json!("a");
    prior["events"][0]["destination"] = json!("bc");
    let mut current = prior.clone();
    current["events"][0]["host"] = json!("WORKER.example.org");
    current["events"][0]["account"] = json!("ab");
    current["events"][0]["destination"] = json!("c");

    let definitions = Definitions::default();
    assert_eq!(
        definitions.compare(input(&prior), input(&current)).outcome,
        Outcome::Changed(vec![
            changed("account", "a", "ab"),
            changed("destination", "bc", "c"),
        ])
    );

    let mut current = prior.clone();
    current["events"][0]["process"] = json!("Upload --batch");
    assert_eq!(
        definitions.compare(input(&prior), input(&current)).outcome,
        Outcome::Changed(vec![changed("process", "upload --batch", "Upload --batch")])
    );
}

#[test]
fn version_one_preserves_account_and_destination_case() {
    let prior = hunt();
    let mut current = prior.clone();
    current["events"][0]["account"] = json!("uploader");
    current["events"][0]["destination"] = json!("Store.example.org");
    assert_eq!(
        Definitions::default()
            .compare(input(&prior), input(&current))
            .outcome,
        Outcome::Changed(vec![
            changed("account", "Uploader", "uploader"),
            changed("destination", "store.example.org", "Store.example.org"),
        ])
    );
}

#[test]
fn only_registered_rules_versions_and_matching_anchors_are_comparable() {
    let mut definitions = Definitions::default();
    let prior = hunt();
    let next = Definition {
        rule: "scheduled-upload",
        version: 2,
        anchors: &[Field::Exact("host")],
        attributes: &[Field::AsciiLowercase("account")],
    };
    let mut current = hunt();
    current["hunt_metadata"]["uuid"] = json!("other");
    assert_eq!(
        definitions.compare(input(&prior), input(&current)).outcome,
        Outcome::Insufficient(Reason::UnknownDefinition)
    );
    definitions
        .register(Definition {
            rule: "other",
            version: 1,
            ..next
        })
        .unwrap();
    assert_eq!(
        definitions.compare(input(&prior), input(&current)).outcome,
        Outcome::Insufficient(Reason::DifferentKey)
    );
    assert_eq!(
        definitions.fingerprint(&prior, 2),
        Err(Reason::UnknownDefinition)
    );
    definitions.register(next).unwrap();
    assert_eq!(
        definitions
            .compare(
                input(&prior),
                Input {
                    version: 2,
                    ..input(&prior)
                }
            )
            .outcome,
        Outcome::Insufficient(Reason::DifferentKey)
    );
    let mut current = hunt();
    current["events"][0]["host"] = json!("other.example.org");
    assert_eq!(
        definitions.compare(input(&prior), input(&current)).outcome,
        Outcome::Insufficient(Reason::DifferentKey)
    );

    let fingerprint = definitions.fingerprint(&prior, 2).unwrap();
    assert_eq!(fingerprint.key.rule, "scheduled-upload");
    assert_eq!(fingerprint.key.version, 2);
    assert_eq!(
        fingerprint.key.anchors["host"],
        Attribute::Text("worker.example.org".into())
    );
    assert_eq!(
        fingerprint.attributes,
        BTreeMap::from([("account", Attribute::Text("uploader".into()))])
    );
    assert_eq!(definitions.register(next), Err(DefinitionError::Duplicate));
    assert_eq!(
        definitions.register(Definition { rule: " ", ..next }),
        Err(DefinitionError::Incomplete)
    );
    assert_eq!(
        definitions.register(Definition {
            version: 3,
            attributes: &[],
            ..next
        }),
        Err(DefinitionError::Incomplete)
    );
    assert_eq!(
        definitions.register(Definition {
            version: 3,
            anchors: &[],
            ..next
        }),
        Err(DefinitionError::Incomplete)
    );
    assert_eq!(
        definitions.register(Definition {
            version: 3,
            attributes: &[Field::Exact(" ")],
            ..next
        }),
        Err(DefinitionError::InvalidColumn)
    );
    assert_eq!(
        definitions.register(Definition {
            version: 3,
            attributes: &[Field::Exact("host")],
            ..next
        }),
        Err(DefinitionError::InvalidColumn)
    );
    const MIDNIGHT: chrono::NaiveTime = chrono::NaiveTime::MIN;
    const NOON: chrono::NaiveTime = chrono::NaiveTime::from_hms_opt(12, 0, 0).unwrap();
    for attributes in [
        &[Field::Window {
            column: "time",
            timezone: chrono_tz::UTC,
            start: MIDNIGHT,
            end: MIDNIGHT,
        }],
        &[Field::Window {
            column: "time",
            timezone: chrono_tz::UTC,
            start: NOON,
            end: MIDNIGHT,
        }],
    ] {
        assert_eq!(
            definitions.register(Definition {
                version: 3,
                attributes,
                ..next
            }),
            Err(DefinitionError::InvalidWindow)
        );
    }
}

#[test]
fn every_event_must_supply_one_unambiguous_value_per_field() {
    let definitions = Definitions::default();
    let prior = hunt();
    let row = &prior["events"][0];
    let mut repeated = prior.clone();
    repeated["events"] = json!([row, row]);
    assert_eq!(
        definitions.compare(input(&prior), input(&repeated)).outcome,
        Outcome::Exact
    );
    let mut absent = row.clone();
    absent.as_object_mut().unwrap().remove("destination");
    let mut bad_rows = vec![(absent, Reason::Missing("destination"))];
    for (field, value, reason) in [
        (
            "destination",
            json!("elsewhere.example.org"),
            Reason::Conflict("destination"),
        ),
        ("account", json!(12), Reason::Invalid("account")),
        ("process", json!("  "), Reason::Invalid("process")),
        (
            "host",
            json!(["worker.example.org"]),
            Reason::Invalid("host"),
        ),
        (
            "event_time",
            json!("nonsense"),
            Reason::Invalid("event_time"),
        ),
        (
            "event_time",
            json!("2026-11-01T01:30:00"),
            Reason::Invalid("event_time"),
        ),
        (
            "event_time",
            json!("2026-07-06T21:00:00Z"),
            Reason::Conflict("event_time"),
        ),
    ] {
        let mut bad = row.clone();
        bad[field] = value;
        bad_rows.push((bad, reason));
    }
    for (bad, reason) in bad_rows {
        for rows in [json!([row, bad]), json!([bad, row])] {
            repeated["events"] = rows;
            assert_eq!(definitions.fingerprint(&repeated, 1).unwrap_err(), reason);
        }
    }
    repeated["events"] = json!([]);
    assert_eq!(
        definitions
            .compare(input(&repeated), input(&repeated))
            .outcome,
        Outcome::Insufficient(Reason::Missing("events"))
    );
    repeated.as_object_mut().unwrap().remove("events");
    assert_eq!(
        definitions.compare(input(&prior), input(&repeated)).outcome,
        Outcome::Insufficient(Reason::Missing("events"))
    );
    repeated["events"] = json!({});
    assert_eq!(
        definitions.compare(input(&prior), input(&repeated)).outcome,
        Outcome::Insufficient(Reason::Invalid("events"))
    );
    assert_eq!(
        definitions.fingerprint(&json!({}), 1),
        Err(Reason::Missing("hunt_metadata.uuid"))
    );
}

#[test]
fn schedule_uses_the_event_in_the_rules_timezone_and_excludes_the_end() {
    let definitions = Definitions::default();
    let prior = hunt();
    let check = |time: &str| {
        let mut current = prior.clone();
        current["events"][0]["event_time"] = json!(time);
        definitions.compare(input(&prior), input(&current)).outcome
    };
    for outside in [
        "2026-07-06T21:00:00Z",
        "2026-07-06T12:59:59Z",
        "2026-01-06T13:00:00Z",
    ] {
        assert_eq!(
            check(outside),
            Outcome::Changed(vec![Change {
                field: "event_time",
                prior: Attribute::InWindow(true),
                current: Attribute::InWindow(false),
            }]),
            "{outside}"
        );
    }
    assert_eq!(check("2026-07-06T16:59:59-04:00"), Outcome::Exact);
    assert_eq!(check("2026-01-06T14:00:00Z"), Outcome::Exact);
    assert_eq!(check("2026-07-06T13:00:59.999999999Z"), Outcome::Exact);
    assert_eq!(
        check("2026-07-06T13:00:60Z"),
        Outcome::Insufficient(Reason::Invalid("event_time"))
    );
}
