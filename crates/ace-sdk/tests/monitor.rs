//! A module's monitor record (`TaskContext::monitor`): one INFO line under the target
//! `ace_monitor`, in the shape of the core's checks' records (ace3's `MONITOR (path): value`), with
//! the task's identifiers as fields of the record itself, so a filter on the target finds them
//! without the task's span.

use std::sync::Arc;

use ace_results::ObservableKind;
use ace_sdk::example::{Resolver, ResolverSettings};
use ace_sdk::{Observable, TaskContext};
use ace_testkit::LogCapture;
use serde_json::json;
use uuid::Uuid;

fn context(root: Uuid) -> TaskContext<ResolverSettings> {
    TaskContext::new::<Resolver>(
        root,
        Observable::new(ObservableKind::Fqdn, "example.com"),
        Arc::new(ResolverSettings::default()),
    )
}

/// The captured lines, each from its level on: the time before it differs from run to run.
fn records(captured: &LogCapture) -> Vec<String> {
    captured
        .text()
        .lines()
        .map(|line| match line.find("INFO ") {
            Some(at) => line[at..].to_owned(),
            None => line.to_owned(),
        })
        .collect()
}

#[test]
fn a_monitor_record_carries_its_path_value_and_the_tasks_identifiers() {
    let root = Uuid::parse_str("0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b").expect("a uuid");
    let ctx = context(root).with_task_id(7);

    let captured = LogCapture::this_thread();
    // the keys in the order of their names, which is how they're written whether or not
    // serde_json keeps insertion order
    ctx.monitor(
        "example.quota_pause",
        json!({"pause_seconds": 60, "strikes": 1}),
    );

    assert_eq!(
        records(&captured),
        [
            "INFO ace_monitor: MONITOR (example.quota_pause): {\"pause_seconds\":60,\"strikes\":1} \
             path=\"example.quota_pause\" value={\"pause_seconds\":60,\"strikes\":1} \
             root=0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b task=7 module=example_resolver \
             observable=fqdn:example.com"
        ]
    );
}

/// A context made outside a pool, as a module's own test makes one, has no task id: the record
/// leaves the field out rather than making one up.
#[test]
fn a_record_without_a_task_id_leaves_the_field_out() {
    let root = Uuid::parse_str("0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b").expect("a uuid");
    let ctx = context(root);

    let captured = LogCapture::this_thread();
    ctx.monitor("example.gave_up", json!("after 3 tries"));

    assert_eq!(
        records(&captured),
        [
            "INFO ace_monitor: MONITOR (example.gave_up): \"after 3 tries\" \
             path=\"example.gave_up\" value=\"after 3 tries\" \
             root=0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b module=example_resolver \
             observable=fqdn:example.com"
        ]
    );
}

/// A module run as a named instance of the site overlay writes the instance's name as `module`,
/// as its tasks and results carry it.
#[test]
fn an_instance_s_record_carries_the_instance_s_name() {
    let root = Uuid::parse_str("0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b").expect("a uuid");
    let ctx = context(root).with_task_id(7).with_component("eu_resolver");

    let captured = LogCapture::this_thread();
    ctx.monitor("example.gave_up", json!("after 3 tries"));

    assert_eq!(
        records(&captured),
        [
            "INFO ace_monitor: MONITOR (example.gave_up): \"after 3 tries\" \
             path=\"example.gave_up\" value=\"after 3 tries\" \
             root=0b6f2c1e-7d3a-4f5e-9a8b-1c2d3e4f5a6b task=7 module=eu_resolver \
             observable=fqdn:example.com"
        ]
    );
}
