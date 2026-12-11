//! A site's module that reads the root's event time (`Module::READS_EVENT_TIME`) and where its
//! observable came from, as a search around the alert would, and says what it read.

use ace_results::{AnalysisType, ObservableKind};
use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
struct LineStats {
    note: String,
}

impl AnalysisType for LineStats {
    const NAME: &'static str = "site_around_the_alert";
    const VERSION: u32 = 1;
    const MODULE: &'static str = "site_around_the_alert";
}

struct AroundTheAlert;

impl Module for AroundTheAlert {
    const NAME: &'static str = "site_around_the_alert";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const READS_EVENT_TIME: bool = true;
    const READS_ADDED_BY: bool = true;
    type Output = LineStats;
    type Settings = ();
    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(AroundTheAlert)
    }
}

impl Lookup for AroundTheAlert {
    const TCP_PORTS: &'static [u16] = &[];
    async fn analyze(&self, ctx: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
        Ok(Outcome::Skipped(format!(
            "{:?} {:?} at the root {}",
            ctx.event_time().map(|t| t.to_rfc3339()),
            ctx.event_time_source(),
            ctx.at_root()
        )))
    }
}

/// A site's module reads the root's event time and whether its observable came with the
/// submission, as the testkit gives them, which is as the lease does.
#[tokio::test]
async fn a_site_module_reads_the_root_s_event_time_through_the_testkit() {
    let when = chrono::DateTime::parse_from_rfc3339("2026-11-18T09:30:00Z")
        .expect("a time")
        .to_utc();
    let harness = ace_testkit::Harness::<AroundTheAlert>::new()
        .expect("a harness")
        .event_time(when)
        .at_root(true);
    let observable = harness.observable(ObservableKind::Fqdn, "a.example");
    let outcome = harness.run_lookup(observable).await.expect("runs");
    assert_eq!(
        outcome,
        Outcome::Skipped(
            "Some(\"2026-11-18T09:30:00+00:00\") Some(Event) at the root true".to_owned()
        )
    );
}
