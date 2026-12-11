//! Shared helpers for the `eligibility` integration tests.

pub(super) use crate::common;
pub(super) use ace_core::eligibility::{Catalog, Facts, Ineligible, check};
pub(super) use ace_core::modes::{AnalysisMode, Modes};
pub(super) use ace_core::orchestrator::{Orchestrator, Scope};
pub(super) use ace_core::testing::TestDb;
pub(super) use ace_core::tree;
pub(super) use ace_results::{ObservableKind, ObservableRef};
pub(super) use common::{
    file_type_says_email, manifests, result, root_with, start, tasks_of, worker,
};
pub(super) use serde_json::json;
pub(super) use std::collections::BTreeSet;
pub(super) use std::time::Duration;

pub(super) const EMAIL_SHA256: &str =
    "5d2569cdbe088294e456effabcfd8362108468f12deaf6464f95bc5400f85874";

/// ace3's modes, with two alike for these tests: the file group without the YARA module, plus
/// a module that depends on `archive`.
pub(super) fn modes() -> Modes {
    let test = |name: &str| AnalysisMode {
        name: name.to_owned(),
        module_groups: vec!["file".to_owned()],
        enabled_modules: vec!["test_depends_on_archive".to_owned()],
        disabled_modules: vec!["yara_scanner_v3_4".to_owned()],
    };
    Modes::ace3()
        .with_mode(test("test"))
        .with_mode(test("test_again"))
        .with_mode(AnalysisMode {
            name: "test_without_archive".to_owned(),
            module_groups: Vec::new(),
            enabled_modules: vec!["test_depends_on_archive".to_owned()],
            disabled_modules: Vec::new(),
        })
}

pub(super) fn orchestrator() -> Orchestrator {
    Orchestrator::new(Catalog::new(manifests()), modes())
}

pub(super) fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// A result of `analysis_type` on `on`, which added `added` under these paths.
pub(super) async fn add_result(
    db: &ace_core::db::Db,
    root: uuid::Uuid,
    on: tree::ObservableId,
    analysis_type: &str,
    details: serde_json::Value,
    added: &[(tree::ObservableId, Option<&str>)],
) {
    let mut tx = db.begin().await.expect("begins");
    let envelope = result(json!({
        "analysis_type": analysis_type, "schema_version": 1, "details": details,
    }));
    let id = tree::insert_result(&mut tx, root, on, analysis_type, &envelope)
        .await
        .expect("inserts");
    for (observable, path) in added {
        tree::add_result_addition(&mut tx, root, id, *observable, *path)
            .await
            .expect("adds");
    }
    tx.commit().await.expect("commits");
}

/// PLAN.md 7.6: the core's hooks, `observable_modifier` and `configuration_defined_tagging`
/// (`ace_core::hooks`), from an overlay's `hooks:` section.
pub(super) fn hooked(yaml: &str) -> Orchestrator {
    let modes = modes().with_mode(AnalysisMode {
        name: "hooks_test".to_owned(),
        module_groups: vec!["common".to_owned(), "yara".to_owned()],
        enabled_modules: Vec::new(),
        disabled_modules: Vec::new(),
    });
    let overlay = ace_sdk::Overlay::from_yaml(yaml).expect("an overlay");
    let hooks = ace_core::hooks::Hooks::from_section(&overlay.hooks);
    Orchestrator::new(Catalog::new(manifests()), modes).with_hooks(hooks)
}

/// Lands a result of `module` on the task a worker of it claims.
pub(super) async fn land(
    test_db: &TestDb,
    orchestrator: &Orchestrator,
    module: &str,
    envelope: serde_json::Value,
) -> ace_core::orchestrator::Landed {
    let db = test_db.db();
    let worker = worker(test_db, module, &[module], Duration::from_secs(60)).await;
    let task = worker.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    let landed = orchestrator
        .land_result(&mut tx, &worker, &task, &result(envelope))
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    landed
}

pub(super) fn modules(tasks: &[(String, String, String)]) -> Vec<&str> {
    tasks.iter().map(|(module, _, _)| module.as_str()).collect()
}

pub(super) fn cache_orchestrator(settings: Option<serde_json::Value>) -> Orchestrator {
    use super::cache_and_limits::cached;
    let mut lookup = ace_sdk::Component::of(cached::LOOKUP);
    lookup.settings = settings;
    let modes = Modes::ace3()
        .with_mode(AnalysisMode {
            name: "cache_test".to_owned(),
            module_groups: Vec::new(),
            enabled_modules: vec!["test_cached".to_owned(), "test_cached_files".to_owned()],
            disabled_modules: Vec::new(),
        })
        .with_mode(AnalysisMode {
            name: "cache_nrd".to_owned(),
            module_groups: Vec::new(),
            enabled_modules: vec!["test_cached_nrd".to_owned()],
            disabled_modules: Vec::new(),
        });
    Orchestrator::new(
        Catalog::of([
            lookup,
            ace_sdk::Component::of(cached::FILES),
            ace_sdk::Component::of(cached::NRD),
        ]),
        modes,
    )
}

pub(super) async fn kept_rows(db: &ace_core::db::Db) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM cache.results")
        .fetch_one(db.pool())
        .await
        .expect("counts")
}

pub(super) fn found() -> serde_json::Value {
    json!({
        "analysis_type": "qr_code_analysis", "schema_version": 1,
        "details": {"extracted_text": "http://found.example/", "inverted": false},
        "summary": "found it",
        "analyzed": {"tags": ["seen"]},
        "observables": [{"type": "fqdn", "value": "child.example"}],
    })
}

/// A lookup that does nothing, held to an automation limit in the tests below.
pub(super) mod limited {
    use ace_results::ObservableKind;
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    use super::common::stubs::StubOutput;

    pub struct Limited;

    impl Module for Limited {
        const NAME: &'static str = "test_limited";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const AUTOMATION_LIMIT: Option<u32> = Some(2);
        type Output = StubOutput;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Limited)
        }
    }

    impl Lookup for Limited {
        const TCP_PORTS: &'static [u16] = &[];
        async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
            Ok(Outcome::Skipped("a stub".to_owned()))
        }
    }
}

/// Modules for the tests of a dependency that won't store a result (PLAN.md decision 30):
/// `test_dep` takes an FQDN its declaration doesn't decline, `test_dependent` takes an FQDN or a file
/// and depends on it, and `test_chained` depends on `test_dependent`.
pub(super) mod settles {
    use ace_results::ObservableKind;
    use ace_sdk::takes::{Condition, Takes};
    use ace_sdk::{Lookup, Module, ModuleError, Outcome, TaskContext};

    use super::common::stubs::StubOutput;

    pub const DECLINE: &str = "test_decline";
    pub const SKIP: &str = "test_skip";

    macro_rules! stub {
        ($ty:ident) => {
            pub struct $ty;

            impl Lookup for $ty {
                const TCP_PORTS: &'static [u16] = &[];
                async fn analyze(
                    &self,
                    _: &TaskContext<()>,
                ) -> Result<Outcome<StubOutput>, ModuleError> {
                    Ok(Outcome::Skipped("a stub".to_owned()))
                }
            }
        };
    }

    stub!(Dep);
    stub!(Dependent);
    stub!(Chained);

    impl Module for Dep {
        const NAME: &'static str = "test_dep";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const SKIP_DIRECTIVES: &'static [&'static str] = &[SKIP];
        type Output = StubOutput;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Dep)
        }
        fn takes(_: &()) -> Takes {
            Takes::everything().and(
                Condition::Directive(DECLINE.to_owned()).negated(),
                "the test's directive",
            )
        }
    }

    impl Module for Dependent {
        const NAME: &'static str = "test_dependent";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn, ObservableKind::File];
        const DEPENDS_ON: &'static [&'static str] = &["test_dep"];
        type Output = StubOutput;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Dependent)
        }
    }

    impl Module for Chained {
        const NAME: &'static str = "test_chained";
        const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
        const DEPENDS_ON: &'static [&'static str] = &["test_dependent"];
        type Output = StubOutput;
        type Settings = ();
        fn init(_: &()) -> Result<Self, ModuleError> {
            Ok(Chained)
        }
    }

    pub fn manifests() -> Vec<ace_sdk::Manifest> {
        vec![
            ace_sdk::Manifest::lookup::<Dep>(),
            ace_sdk::Manifest::lookup::<Dependent>(),
            ace_sdk::Manifest::lookup::<Chained>(),
        ]
    }
}

pub(super) fn qr(text: &str) -> serde_json::Value {
    json!({
        "analysis_type": "qr_code_analysis", "schema_version": 1,
        "details": {"extracted_text": text, "inverted": false},
        "summary": text,
    })
}

/// The state of `module`'s task on the root's first observable, and whether it ended incomplete.
pub(super) async fn state_of(
    db: &ace_core::db::Db,
    root: uuid::Uuid,
    module: &str,
) -> (String, bool) {
    sqlx::query_as(
        "SELECT state::text, incomplete FROM queue.tasks WHERE root_id = $1 AND module = $2
         AND observable_id = (SELECT min(id) FROM analysis.observables WHERE root_id = $1)",
    )
    .bind(root)
    .bind(module)
    .fetch_one(db.pool())
    .await
    .expect("a task")
}
