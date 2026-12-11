//! Shared harness, stubs, and helpers for the `ace-service` integration tests.

pub(crate) use ace_core::bucket::{ALERT_FILES, Bucket, BucketSettings, Hold};
pub(crate) use ace_core::eligibility::Catalog;
pub(crate) use ace_core::modes::Modes;
pub(crate) use ace_core::orchestrator::{Orchestrator, OrchestratorError};
pub(crate) use ace_core::submit::{Origin, Submission, SubmittedFile};
pub(crate) use ace_core::svs::hosts::{HostFields, match_target};
pub(crate) use ace_core::svs::samples::{
    self as svs_samples, CaptureResult, CaptureStatus, Label, SVS_SAMPLES, Strength,
    aggregate_label, capture_hold,
};
pub(crate) use ace_core::svs::validations as svs_queue;
pub(crate) use ace_core::svs::yara as svs_yara;
pub(crate) use ace_core::svs::yara::diff::{
    Category as ValidationCategory, Outcome as ValidationOutcome,
};
pub(crate) use ace_core::svs::yara::replay::{
    Child as ReplayChild, Replay, ReplayError, ReplayRequest, ReplayResult, Replayer,
};
pub(crate) use ace_core::svs::{
    AttributionConfidence, MARKER_MISMATCH_SIGNATURE, RunState, SvsStatus,
};
pub(crate) use ace_core::testing::TestDb;
pub(crate) use ace_core::testing::rule_repo::{RuleRepo, rule};
pub(crate) use ace_core::tree::{self, NewRoot};
pub(crate) use ace_core::{Db, queue};
pub(crate) use ace_results::{AlertPath, AnalysisType, NewObservable, ObservableKind};
pub(crate) use ace_sdk::actions::RemediationAction;
pub(crate) use ace_sdk::lists::{ListSpec, MAX_ENTRIES};
pub(crate) use ace_sdk::writes::SvsCaptureCandidate;
pub(crate) use ace_sdk::{Lookup, Manifest, Module, ModuleError, Outcome, TaskContext};
pub(crate) use ace_service::filters::{self as filter_model, FilterScreen};
pub(crate) use ace_service::{
    ALERT_WRITE, ActionQuery, Actor, ApiKeyId, CATALOG, CampaignChoice, CommandState, Component,
    CoverageState, CrashFilter, CrashInput, DetectionExpiry, DetectionFilter, DetectionPage,
    DetectionPointFilter, DetectionStatus, Effect, EventChoice, EventEdit, EventRef, EventTimes,
    GroupId, GroupSuppressed, Holder, HuntRun, HuntState, HuntSubmission, HuntValidation,
    ListEntry, LoadedHuntRow, MAX_CRASHES_PAGE, MIN_PASSWORD_CHARS, MalwareChoice, MatchKind,
    NewDetection, NewEvent, NewListEntry, NewSession, Password, PermissionName, PermissionPattern,
    PreferenceKey, PreferenceValue, Profile, QaPruned, QaPurge, QaRuleFilter, QaSort, QaStatus,
    RequestParts, SESSION_LIFETIME_SECONDS, Service, ServiceError, SessionCookie,
    SuppressionReason, TargetKey, Theme, ThemePreference, Transport, USER_SELF, USER_WRITE, UserId,
    Username, with_source_ip,
};
pub(crate) use ace_service::{
    Addition, Alert, AlertFile, AlertObservable, AlertSummary, AlertTree, AnalysisState,
    MAX_GRAPH_EDGES, MAX_GRAPH_NODES, MAX_LABEL_CHARS, ModuleResult, Relationship, graph_of,
};
pub(crate) use ace_service::{AlertQuery, AlertSort, FilterEntry, FilterValue};
pub(crate) use ace_service::{AlertSvsView, MarkerMismatch, RunRef, TestHost};
pub(crate) use ace_service::{
    BatchRules, DispositionClass, DispositionClasses, Dispositions, SkipCause, Verdict,
    VerdictSource, effective_verdict,
};
pub(crate) use ace_service::{ResultSelection, ValidationAsk, ValidationQuery};
pub(crate) use ace_service::{SampleQuery, SampleSort};
pub(crate) use ace_store::{BucketConfig, NodeCache, Store};
pub(crate) use ace_testkit::LogCapture;
pub(crate) use chrono::Utc;
pub(crate) use schemars::JsonSchema;
pub(crate) use serde::Serialize;
pub(crate) use serde_json::{Value, json};
pub(crate) use sha2::{Digest, Sha256};
pub(crate) use std::collections::BTreeMap;
pub(crate) use std::collections::BTreeSet;
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::sync::{Arc, Mutex};
pub(crate) use std::time::{Duration, Instant};
pub(crate) use tokio_util::sync::CancellationToken;
pub(crate) use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct StubOutput {
    pub(crate) note: String,
}

impl AnalysisType for StubOutput {
    const NAME: &'static str = "test_stub";
    const VERSION: u32 = 1;
    const MODULE: &'static str = "test_stub";
}

macro_rules! stub {
    ($ty:ident, $name:literal) => {
        pub(crate) struct $ty;

        impl Module for $ty {
            const NAME: &'static str = $name;
            const INPUTS: &'static [ObservableKind] = ObservableKind::BUILTIN;
            type Output = StubOutput;
            type Settings = ();

            fn init(_: &()) -> Result<Self, ModuleError> {
                Ok($ty)
            }
        }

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

// Named for ace3's modules, so ace3's modes choose them. This crate can't depend on an ace-mod-*
// crate, not even for its tests (crates/ace-layering).
stub!(CorrelationStub, "rdap_analyzer");

stub!(DispositionedStub, "alert_added_to_event");

/// A list for the tests, as a module declares one (PLAN.md 5.14).
pub(crate) const TEST_LIST: ListSpec = ListSpec {
    name: "test_whitelist",
    description: "a list for the tests",
    typed: false,
};

/// A typed one, whose entries name an observable type.
pub(crate) const TYPED_LIST: ListSpec = ListSpec {
    name: "test_typed_list",
    description: "a typed list for the tests",
    typed: true,
};

/// The list 7.6's `observable_detection` module reads, which the `detection` service keeps.
pub(crate) const DETECTION_SPEC: ListSpec = ListSpec {
    name: ace_service::DETECTION_LIST,
    description: "the observables ACE detects",
    typed: true,
};

/// A module that reads the lists. No mode names it, so it never runs.
pub(crate) struct ListReader;

impl Module for ListReader {
    const NAME: &'static str = "test_list_reader";
    const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
    const LISTS: &'static [ListSpec] = &[TEST_LIST, TYPED_LIST, DETECTION_SPEC];
    type Output = StubOutput;
    type Settings = ();

    fn init(_: &()) -> Result<Self, ModuleError> {
        Ok(ListReader)
    }
}

impl Lookup for ListReader {
    const TCP_PORTS: &'static [u16] = &[];

    async fn analyze(&self, _: &TaskContext<()>) -> Result<Outcome<StubOutput>, ModuleError> {
        Ok(Outcome::Skipped("a stub".to_owned()))
    }
}

pub(crate) fn orchestrator() -> Orchestrator {
    let catalog = Catalog::new(vec![
        Manifest::lookup::<CorrelationStub>(),
        Manifest::lookup::<DispositionedStub>(),
        Manifest::lookup::<ListReader>(),
    ]);
    Orchestrator::new(catalog, Modes::ace3())
}

pub(crate) fn service(db: &Db) -> Service {
    Service::new(db.clone(), orchestrator()).with_actions(test_actions())
}

/// A file collector that collects nothing, for the file collections' tests (PLAN.md 7.9).
pub(crate) static TEST_COLLECTOR: ace_sdk::actions::ActionSpec = ace_sdk::actions::ActionSpec::new(
    ace_sdk::actions::ActionKind::FileCollection,
    "edr",
    "Test EDR",
    "Collects files in tests.",
    "file_location",
);

/// ace3's test remediator and a test collector.
pub(crate) fn test_actions() -> ace_core::actions::ActionCatalog {
    ace_core::actions::ActionCatalog::new(&[&ace_sdk::actions::TEST_REMEDIATOR, &TEST_COLLECTOR])
        .expect("a catalog")
}

/// The stack's bucket, with a node cache of the test's own, which goes when the directory does.
pub(crate) async fn bucket(db: &Db) -> (Bucket, tempfile::TempDir) {
    let cache = tempfile::tempdir().expect("a cache directory");
    let store = Store::new(
        &BucketConfig::from_env().expect("the ACE_RS_BUCKET_* variables"),
        NodeCache::new(cache.path(), 1 << 30).expect("a cache"),
    )
    .await;
    (
        Bucket::new(db.clone(), store, BucketSettings::default()),
        cache,
    )
}

/// A submission in correlation mode with one fqdn, and one file spooled for it.
pub(crate) async fn submission(bucket: &Bucket, bytes: &[u8]) -> (Submission, Vec<SubmittedFile>) {
    let submission = serde_json::from_value(json!({
        "description": "a submission",
        "analysis_mode": "correlation",
        "observables": [{"type": "fqdn", "value": "evil.example.com"}],
    }))
    .expect("a submission");
    let file = SubmittedFile {
        path: AlertPath::new("mail/a.txt".to_owned()).expect("a path"),
        spooled: bucket.store().spool_bytes(bytes).await.expect("spools"),
    };
    (submission, vec![file])
}

/// A submitted alert with a file: the root and the file's observable.
pub(crate) async fn file_alert(db: &Db, bucket: &Bucket) -> (Uuid, i64) {
    file_alert_with(db, bucket, b"some file").await
}

/// `file_alert` with these bytes, for a test that collects them, since other tests share the bucket.
/// The submission is in correlation mode, which makes its root an alert (PLAN.md decision 54).
pub(crate) async fn file_alert_with(db: &Db, bucket: &Bucket, bytes: &[u8]) -> (Uuid, i64) {
    let (submission, files) = submission(bucket, bytes).await;
    let root = service(db)
        .submit(&admin(db).await, bucket, &submission, &files)
        .await
        .expect("submits")
        .uuid;
    let observable = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND type = 'file'",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("the file");
    (root, observable)
}

pub(crate) async fn root_count(db: &Db) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM analysis.roots")
        .fetch_one(db.pool())
        .await
        .expect("counts")
}

pub(crate) async fn src_ip_of_last(db: &Db) -> Option<String> {
    sqlx::query_scalar("SELECT host(src_ip) FROM service.audit ORDER BY id DESC LIMIT 1")
        .fetch_one(db.pool())
        .await
        .expect("reads")
}

/// An alert with one observable and its first task queued.
pub(crate) async fn alert(db: &Db) -> Uuid {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tree::upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::Fqdn, "evil.example.com"),
    )
    .await
    .expect("adds");
    orchestrator()
        .start(&mut tx, root.id)
        .await
        .expect("starts");
    tx.commit().await.expect("commits");
    root.id
}

/// What a disposition left on the root's row.
#[derive(Debug, PartialEq)]
pub(crate) struct Row {
    pub(crate) mode: String,
    pub(crate) disposition: Option<String>,
    pub(crate) dispositioned_at_set: bool,
    pub(crate) by: Option<Value>,
}

pub(crate) async fn row(db: &Db, root: Uuid) -> Row {
    let (mode, disposition, dispositioned_at_set, by): (
        String,
        Option<String>,
        bool,
        Option<Value>,
    ) = sqlx::query_as(
        "SELECT analysis_mode, disposition, dispositioned_at IS NOT NULL,
                dispositioned_by::jsonb
         FROM analysis.roots WHERE id = $1",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    Row {
        mode,
        disposition,
        dispositioned_at_set,
        by,
    }
}

/// Each task as (module, state), in module order.
pub(crate) async fn tasks(db: &Db, root: Uuid) -> Vec<(String, String)> {
    sqlx::query_as("SELECT module, state::text FROM queue.tasks WHERE root_id = $1 ORDER BY module")
        .bind(root)
        .fetch_all(db.pool())
        .await
        .expect("reads")
}

pub(crate) fn user(id: UserId) -> Actor {
    Actor::User {
        id,
        name: "alice".to_owned(),
    }
}

pub(crate) fn component(name: &str) -> Actor {
    Actor::Internal {
        id: Component::new(name).expect("a valid name"),
    }
}

pub(crate) fn key(id: ApiKeyId, owner: Option<UserId>) -> Actor {
    Actor::ApiKey {
        id,
        name: "triage".to_owned(),
        owner,
    }
}

pub(crate) fn pattern(major: &str, minor: &str) -> PermissionPattern {
    PermissionPattern::new(major, minor).expect("a valid pattern")
}

pub(crate) fn name(major: &str, minor: &str) -> PermissionName {
    PermissionName::new(major, minor).expect("a valid name")
}

/// Gives a holder a row to stand on, since 5.4 gave a grant a foreign key on its holder. These can't
/// log in: nothing hashes to this password.
pub(crate) async fn exists(db: &Db, holder: &Holder) {
    match holder {
        Holder::User(id) => {
            sqlx::query(
                "INSERT INTO service.users (id, username, password_hash, created_by)
                 VALUES ($1, $2, '$argon2id$none', '{\"kind\": \"internal\", \"id\": \"test\"}')
                 ON CONFLICT DO NOTHING",
            )
            .bind(id.0)
            .bind(format!("u{}", id.0.simple()))
            .execute(db.pool())
            .await
            .expect("seeds a user");
        }
        Holder::ApiKey(id) => {
            sqlx::query(
                "INSERT INTO service.api_keys (id, name, secret_hash, created_by)
                 VALUES ($1, 'triage', decode(repeat('00', 32), 'hex'),
                         '{\"kind\": \"internal\", \"id\": \"test\"}')
                 ON CONFLICT DO NOTHING",
            )
            .bind(id.0)
            .execute(db.pool())
            .await
            .expect("seeds a key");
        }
        Holder::Group(_) | Holder::Component(_) => {}
    }
}

/// An admin, as 5.4's first admin is: `*:*`, on a row the service didn't write here, since nothing
/// can grant until someone holds `user:write`.
pub(crate) async fn admin(db: &Db) -> Actor {
    let id = UserId(Uuid::from_u128(0xAD));
    exists(db, &Holder::User(id)).await;
    sqlx::query(
        "INSERT INTO service.permissions (user_id, major, minor, effect, created_by)
         VALUES ($1, '*', '*', 'allow', '{\"kind\": \"internal\", \"id\": \"test\"}')
         ON CONFLICT ON CONSTRAINT permissions_are_unique DO NOTHING",
    )
    .bind(id.0)
    .execute(db.pool())
    .await
    .expect("seeds");
    user(id)
}

/// Grants through the service, as an admin.
pub(crate) async fn grant(db: &Db, holder: &Holder, major: &str, minor: &str, effect: Effect) {
    exists(db, holder).await;
    service(db)
        .grant(&admin(db).await, holder, &pattern(major, minor), effect)
        .await
        .expect("grants");
}

/// Everything each actor's disposition needs.
pub(crate) async fn may_disposition(db: &Db, holders: &[Holder]) {
    for holder in holders {
        grant(db, holder, "alert", "write", Effect::Allow).await;
    }
}

pub(crate) async fn group_of(db: &Db, id: Uuid, member: UserId) -> Holder {
    sqlx::query("INSERT INTO service.groups (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(id.to_string())
        .execute(db.pool())
        .await
        .expect("adds a group");
    exists(db, &Holder::User(member)).await;
    sqlx::query("INSERT INTO service.group_members (group_id, user_id) VALUES ($1, $2)")
        .bind(id)
        .bind(member.0)
        .execute(db.pool())
        .await
        .expect("adds a member");
    Holder::Group(GroupId(id))
}

/// Each kind of actor and the rows that make up what it holds. A key with an owner needs a row on
/// both, and a user can hold through a group, so each row goes to all of `holders`.
pub(crate) struct Who {
    pub(crate) actor: Actor,
    pub(crate) holders: Vec<Holder>,
}

/// One of each kind of actor, new each call, so rows from another case don't reach it.
pub(crate) async fn everyone(db: &Db, serial: &mut u128) -> Vec<Who> {
    let mut next = || {
        *serial += 1;
        Uuid::from_u128(*serial)
    };
    let direct = UserId(next());
    let member = UserId(next());
    let group = group_of(db, next(), member).await;
    let owner = UserId(next());
    let owned = ApiKeyId(next());
    let unowned = ApiKeyId(next());
    let internal = format!("component-{}", next().as_u128());
    vec![
        Who {
            actor: user(direct),
            holders: vec![Holder::User(direct)],
        },
        Who {
            actor: user(member),
            holders: vec![group],
        },
        Who {
            actor: key(owned, Some(owner)),
            holders: vec![Holder::ApiKey(owned), Holder::User(owner)],
        },
        Who {
            actor: key(unowned, None),
            holders: vec![Holder::ApiKey(unowned)],
        },
        Who {
            actor: component(&internal),
            holders: vec![Holder::Component(Component::new(&internal).expect("valid"))],
        },
    ]
}

pub(crate) fn lower(text: &str) -> String {
    text.to_lowercase()
}

pub(crate) fn upper(text: &str) -> String {
    text.to_uppercase()
}

/// `aLeRt`
pub(crate) fn mixed(text: &str) -> String {
    text.chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect()
}

#[derive(Debug, PartialEq)]
pub(crate) struct AuditRow {
    pub(crate) actor: Value,
    pub(crate) action: String,
    pub(crate) target: (String, String),
    pub(crate) before: Option<Value>,
    pub(crate) after: Option<Value>,
    pub(crate) details: Value,
}

pub(crate) type RawAudit = (
    Value,
    String,
    String,
    String,
    Option<Value>,
    Option<Value>,
    Value,
);

pub(crate) async fn audit_rows(db: &Db) -> Vec<AuditRow> {
    let rows: Vec<RawAudit> = sqlx::query_as(
        "SELECT actor::jsonb, action, target_kind, target_id, before, after, details
         FROM service.audit ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads");
    rows.into_iter()
        .map(
            |(actor, action, kind, id, before, after, details)| AuditRow {
                actor,
                action,
                target: (kind, id),
                before,
                after,
                details,
            },
        )
        .collect()
}

pub(crate) async fn last_audit(db: &Db) -> AuditRow {
    audit_rows(db).await.pop().expect("an audit row")
}

/// A row in `service.permissions`, whole.
pub(crate) async fn permission_rows(db: &Db) -> Vec<(i64, Option<Uuid>, String, String, String)> {
    sqlx::query_as(
        "SELECT id, user_id, major::text, minor::text, effect::text
         FROM service.permissions ORDER BY id",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// The test-only key the reference dumps' archive was sealed with.
pub(crate) fn archive_key() -> ace_core::email_archive::ArchiveKey {
    ace_core::email_archive::ArchiveKey::new(*b"ace4 test-only email archive key")
}

pub(crate) fn email_archive(bucket: &Bucket, db: &Db) -> ace_core::email_archive::EmailArchive {
    ace_core::email_archive::EmailArchive::new(
        db.clone(),
        bucket.clone(),
        ace_core::email_archive::ArchiveConfig::default().with_key(archive_key()),
    )
}

/// ace3's crash listing: failed tasks newest first, filtered by root and module, in pages, with one
/// task's inputs as the bucket has them. Tasks in other states aren't crashes.
/// A root with an fqdn, made an alert when `alerted`, and a detection on it as a module's result raises one.
pub(crate) async fn detected(db: &Db, alerted: bool, description: &str) -> (Uuid, i64) {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let observable = tree::upsert_observable(
        &mut tx,
        root.id,
        &NewObservable::new(ObservableKind::Fqdn, "evil.example.com"),
    )
    .await
    .expect("adds");
    tx.commit().await.expect("commits");
    if alerted {
        sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
            .bind(root.id)
            .execute(db.pool())
            .await
            .expect("makes it an alert");
    }
    let id = detection_on(db, root.id, observable.id.0, description).await;
    (root.id, id)
}

pub(crate) async fn detection_on(db: &Db, root: Uuid, observable: i64, description: &str) -> i64 {
    let result: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details)
         VALUES ($1, $2, 'rdap_analyzer', 'test_stub', 1, '{}')
         ON CONFLICT ON CONSTRAINT results_one_per_module DO UPDATE SET details = excluded.details
         RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .fetch_one(db.pool())
    .await
    .expect("a result");
    sqlx::query_scalar(
        "INSERT INTO analysis.detections (root_id, observable_id, result_id, description, details)
         VALUES ($1, $2, $3, $4, '{\"rule\": \"<b>x</b>\"}') RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(result)
    .bind(description)
    .fetch_one(db.pool())
    .await
    .expect("a detection")
}

pub(crate) const QA_UUID: &str = "4c3c8330-545d-4673-9a7c-7bd4597d0098";

/// A match record as the YARA module writes one, with meta a rule's author could write.
pub(crate) fn qa_record(uuid: &str) -> Value {
    json!({
        "rule": "qa_rule",
        "namespace": "ns",
        "meta": {"uuid": uuid, "modifiers": "qa", "description": "<script>alert(1)</script>"},
        "tags": ["candidate"],
        "commit": "c0ffee",
        "ruleset": null,
        "target": "mail/a.txt",
        "strings": [
            [10, "$a", {"base64": "RVZJTA=="}],
            [4, "$a", {"base64": "RVZJTA=="}],
            [7, "$b", {"base64": "RVZJTA=="}],
        ],
        "context": [],
        "match_context": [],
    })
}

/// A kept QA match of `uuid` at `version` on a file alert's file, held as the core's recorder holds one.
pub(crate) async fn qa_match(
    db: &Db,
    bucket: &Bucket,
    root: Uuid,
    observable: i64,
    uuid: &str,
    version: &str,
) -> i64 {
    let (id, sha256, expires_at): (i64, String, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "INSERT INTO yara.qa_matches
             (signature_uuid, signature_version, rule, namespace, sha256, file_path, root_id,
              observable_id, match, expires_at)
         SELECT $3, $4, 'qa_rule', 'ns', o.value, 'mail/a.txt', o.root_id, o.id, $5,
                now() + interval '30 days'
         FROM analysis.observables o WHERE o.root_id = $1 AND o.id = $2
         RETURNING id, sha256, expires_at",
    )
    .bind(root)
    .bind(observable)
    .bind(uuid)
    .bind(version)
    .bind(qa_record(uuid))
    .fetch_one(db.pool())
    .await
    .expect("a QA match");
    bucket
        .hold(
            ALERT_FILES,
            &sha256.parse().expect("a sha256"),
            &Hold::new(ace_core::yara_qa::HOLDER_KIND, id.to_string()).until(expires_at),
        )
        .await
        .expect("holds");
    id
}

/// Every QA match and every hold, whole.
pub(crate) async fn qa_state(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT row_to_json(q)::text FROM yara.qa_matches q
         UNION ALL SELECT row_to_json(h)::text FROM store.holds h
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// Moves a QA match and its hold past their expiry.
pub(crate) async fn expire_qa_match(db: &Db, id: i64) {
    sqlx::query("UPDATE yara.qa_matches SET expires_at = now() - interval '1 day' WHERE id = $1")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("expires the match");
    sqlx::query(
        "UPDATE store.holds SET expires_at = now() - interval '1 day'
         WHERE holder_kind = 'yara_qa' AND holder_id = $1",
    )
    .bind(id.to_string())
    .execute(db.pool())
    .await
    .expect("expires its hold");
}

pub(crate) const PASSWORD: &str = "correct horse battery staple";

pub(crate) const OTHER_PASSWORD: &str = "a different long passphrase";

pub(crate) fn username(name: &str) -> Username {
    Username::new(name).expect("a valid username")
}

pub(crate) async fn new_user(service: &Service, actor: &Actor, name: &str) -> UserId {
    service
        .create_user(
            actor,
            &username(name),
            Password::new(PASSWORD),
            &Profile::default(),
        )
        .await
        .expect("makes a user")
}

/// Every row that can authenticate, whole.
pub(crate) async fn credential_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT row_to_json(u)::text FROM service.users u
         UNION ALL SELECT row_to_json(k)::text FROM service.api_keys k
         UNION ALL SELECT row_to_json(s)::text FROM service.sessions s
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

pub(crate) fn request<'a>(method: &'a str, cookie: Option<&'a str>) -> RequestParts<'a> {
    RequestParts {
        transport: Transport::Plain,
        method,
        authorization: None,
        cookie,
        sec_fetch_site: None,
        origin: None,
        host: Some("ace.example.com:7443"),
    }
}

/// One record a subscriber saw, with its fields: ace3's `LogRecord`, for the SVS logging contract's
/// tests (PLAN.md 7.10 batch 9).
#[derive(Debug, Clone)]
pub(crate) struct LogRecord {
    pub(crate) level: tracing::Level,
    pub(crate) message: String,
    /// Every field its callsite declares, set or not: what ace3's `hasattr` asks of a record.
    pub(crate) declared: Vec<&'static str>,
    /// The fields it set, as text. One left unset, ace3's None, isn't here.
    pub(crate) fields: std::collections::BTreeMap<String, String>,
}

impl LogRecord {
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.fields.get(name).map(String::as_str)
    }

    /// ace3's `_assert_fields`: the record carries each of `fields`.
    #[track_caller]
    pub(crate) fn carries(&self, fields: &[&str]) {
        let missing: Vec<&&str> = fields
            .iter()
            .filter(|name| !self.declared.contains(name))
            .collect();
        assert!(missing.is_empty(), "{:?} lacks {missing:?}", self.message);
    }
}

impl tracing::field::Visit for LogRecord {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields
                .insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_owned();
        } else {
            self.fields
                .insert(field.name().to_owned(), value.to_owned());
        }
    }
}

/// The records a thread's subscriber kept, as ace3's `caplog.records`.
#[derive(Clone, Default)]
pub(crate) struct Records(Arc<Mutex<Vec<LogRecord>>>);

impl Records {
    /// ace3's `_records`: the records whose message starts with `prefix`, in order.
    pub(crate) fn starting(&self, prefix: &str) -> Vec<LogRecord> {
        self.0
            .lock()
            .expect("a lock")
            .iter()
            .filter(|record| record.message.starts_with(prefix))
            .cloned()
            .collect()
    }

    /// The one record whose message starts with `prefix`.
    #[track_caller]
    pub(crate) fn one(&self, prefix: &str) -> LogRecord {
        let mut found = self.starting(prefix);
        assert_eq!(found.len(), 1, "one record starting {prefix:?}: {found:?}");
        found.remove(0)
    }

    pub(crate) fn clear(&self) {
        self.0.lock().expect("a lock").clear();
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Records {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let metadata = event.metadata();
        let mut record = LogRecord {
            level: *metadata.level(),
            message: String::new(),
            declared: metadata.fields().iter().map(|field| field.name()).collect(),
            fields: std::collections::BTreeMap::new(),
        };
        event.record(&mut record);
        self.0.lock().expect("a lock").push(record);
    }
}

/// A subscriber of this thread's own that keeps each record with its fields, as ace3's `caplog` does.
pub(crate) fn record_capture() -> (Records, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let records = Records::default();
    let subscriber = tracing_subscriber::registry().with(records.clone());
    (records, tracing::subscriber::set_default(subscriber))
}

pub(crate) fn boss_json() -> Value {
    json!({"kind": "user", "id": Uuid::from_u128(0xAD), "name": "alice"})
}

pub(crate) fn display_name(name: &str) -> Profile {
    Profile {
        display_name: Some(name.to_owned()),
        ..Profile::default()
    }
}

/// Every group and membership, whole.
pub(crate) async fn group_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT row_to_json(g)::text FROM service.groups g
         UNION ALL SELECT row_to_json(m)::text FROM service.group_members m
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// A user who holds these, acting as themselves.
pub(crate) async fn holding(
    service: &Service,
    db: &Db,
    name: &str,
    grants: &[(&str, &str)],
) -> Actor {
    let boss = admin(db).await;
    let id = new_user(service, &boss, name).await;
    for (major, minor) in grants {
        service
            .grant(
                &boss,
                &Holder::User(id),
                &pattern(major, minor),
                Effect::Allow,
            )
            .await
            .expect("grants");
    }
    Actor::User {
        id,
        name: name.to_owned(),
    }
}

pub(crate) fn actor_id(actor: &Actor) -> UserId {
    match actor {
        Actor::User { id, .. } => *id,
        _ => panic!("a user"),
    }
}

pub(crate) fn actor_json(actor: &Actor) -> Value {
    serde_json::to_value(actor).expect("JSON")
}

/// Every comment row, whole.
pub(crate) async fn comment_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT * FROM (SELECT row_to_json(c)::text FROM analysis.observable_comments c ORDER BY id) o
         UNION ALL
         SELECT * FROM (SELECT row_to_json(c)::text FROM analysis.alert_comments c ORDER BY id) a",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

pub(crate) fn theme(mode: Theme) -> PreferenceValue {
    PreferenceValue::Theme(ThemePreference { mode })
}

pub(crate) async fn preference_rows(db: &Db) -> Vec<(Uuid, String, Value)> {
    sqlx::query_as("SELECT user_id, key, value FROM service.user_preferences ORDER BY user_id, key")
        .fetch_all(db.pool())
        .await
        .expect("reads")
}

/// One alert of the list's fixtures.
pub(crate) struct Fixture<'a> {
    pub(crate) title: &'a str,
    /// When it became an alert, as Postgres reads a timestamptz.
    pub(crate) alerted: &'a str,
    /// The disposition and the name of who set it, when it has one.
    pub(crate) disposition: Option<(&'a str, &'a str, &'a str)>,
    pub(crate) event_time: Option<&'a str>,
    pub(crate) observables: &'a [(ObservableKind, &'a str, &'a [&'a str])],
    /// A result of this module, with these tags, on the first observable.
    pub(crate) result: Option<(&'a str, &'a [&'a str])>,
    /// A detection by this signature uuid and version on the first observable.
    pub(crate) signature: Option<(&'a str, Option<&'a str>)>,
}

impl Default for Fixture<'_> {
    fn default() -> Self {
        Fixture {
            title: "",
            alerted: "2026-01-01T00:00:00Z",
            disposition: None,
            event_time: None,
            observables: &[],
            result: None,
            signature: None,
        }
    }
}

pub(crate) async fn listed(db: &Db, fixture: Fixture<'_>) -> Uuid {
    let root = NewRoot {
        description: fixture.title.to_owned(),
        ..NewRoot::new("correlation")
    };
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let mut first = None;
    for (kind, value, tags) in fixture.observables {
        let mut observable = NewObservable::new(*kind, *value);
        observable.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        let added = tree::upsert_observable(&mut tx, root.id, &observable)
            .await
            .expect("adds");
        first.get_or_insert(added.id.0);
    }
    tx.commit().await.expect("commits");
    sqlx::query(
        "UPDATE analysis.roots SET alerted_at = $2::timestamptz,
                event_time = $3::timestamptz,
                event_time_source = CASE WHEN $3 IS NULL THEN 'unset' ELSE 'event' END::analysis.event_time_source
         WHERE id = $1",
    )
    .bind(root.id)
    .bind(fixture.alerted)
    .bind(fixture.event_time)
    .execute(db.pool())
    .await
    .expect("makes it an alert");
    if let Some((disposition, by, at)) = fixture.disposition {
        sqlx::query(
            "UPDATE analysis.roots SET disposition = $2, dispositioned_at = $4::timestamptz,
                    dispositioned_by = jsonb_build_object('kind', 'user', 'id', gen_random_uuid()::text, 'name', $3::text)
             WHERE id = $1",
        )
        .bind(root.id)
        .bind(disposition)
        .bind(by)
        .bind(at)
        .execute(db.pool())
        .await
        .expect("dispositions it");
    }
    let observable = first.unwrap_or_default();
    let mut result_id: Option<i64> = None;
    if let Some((module, tags)) = fixture.result {
        let tags: Vec<String> = tags.iter().map(|tag| (*tag).to_owned()).collect();
        result_id = Some(
            sqlx::query_scalar(
                "INSERT INTO analysis.results (root_id, observable_id, module, analysis_type, schema_version, details, tags)
                 VALUES ($1, $2, $3, 'test_stub', 1, '{}', $4) RETURNING id",
            )
            .bind(root.id)
            .bind(observable)
            .bind(module)
            .bind(&tags)
            .fetch_one(db.pool())
            .await
            .expect("a result"),
        );
    }
    if let Some((uuid, version)) = fixture.signature {
        sqlx::query(
            "INSERT INTO analysis.detections
                 (root_id, observable_id, result_id, description, signature_uuid, signature_version, signature_family)
             VALUES ($1, $2, $3, 'a rule matched', $4, $5, 'yara')",
        )
        .bind(root.id)
        .bind(observable)
        .bind(result_id)
        .bind(uuid)
        .bind(version)
        .execute(db.pool())
        .await
        .expect("a detection");
    }
    root.id
}

pub(crate) const SIGNATURE_ONE: &str = "4C3C8330-545D-4673-9A7C-7BD4597D0001";

pub(crate) const SIGNATURE_TWO: &str = "4c3c8330-545d-4673-9a7c-7bd4597d0002";

pub(crate) const FILE_SHA256: &str =
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

pub(crate) const HOSTILE_TITLE: &str = "quarterly'; DROP TABLE analysis.roots; --";

pub(crate) async fn list_fixtures(db: &Db) -> (Uuid, Uuid, Uuid, Uuid) {
    let a = listed(
        db,
        Fixture {
            title: "Phish from evil.example.com",
            alerted: "2026-01-10T10:00:00Z",
            event_time: Some("2026-01-10T09:00:00Z"),
            observables: &[(ObservableKind::Fqdn, "evil.example.com", &["phish"])],
            result: Some(("rdap_analyzer", &["whois"])),
            signature: Some((SIGNATURE_ONE, Some("v1"))),
            ..Fixture::default()
        },
    )
    .await;
    let b = listed(
        db,
        Fixture {
            title: r"100% off_sale \ invoice",
            alerted: "2026-01-11T10:00:00Z",
            disposition: Some(("FALSE_POSITIVE", "alice", "2026-01-12T08:00:00Z")),
            observables: &[
                (ObservableKind::Ipv4, "10.0.0.1", &[]),
                (ObservableKind::Url, "https://evil.example.com/a,b:c", &[]),
            ],
            ..Fixture::default()
        },
    )
    .await;
    // when B did, so the order's tie is broken by the id
    let c = listed(
        db,
        Fixture {
            title: "Weekly report",
            alerted: "2026-01-11T10:00:00Z",
            disposition: Some(("DELIVERY", "bob", "2026-01-13T08:00:00Z")),
            observables: &[(ObservableKind::Fqdn, "other.example", &["Phishing-Kit"])],
            signature: Some((SIGNATURE_TWO, None)),
            ..Fixture::default()
        },
    )
    .await;
    let d = listed(
        db,
        Fixture {
            title: HOSTILE_TITLE,
            alerted: &(Utc::now() - chrono::Duration::hours(1)).to_rfc3339(),
            observables: &[(ObservableKind::File, FILE_SHA256, &[])],
            ..Fixture::default()
        },
    )
    .await;
    // a root that isn't an alert is never listed
    let root = NewRoot {
        description: "Phish, but never an alert".to_owned(),
        ..NewRoot::new("correlation")
    };
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    (a, b, c, d)
}

pub(crate) fn text(name: &str, inverted: bool, values: &[&str]) -> FilterEntry {
    FilterEntry::text(name, inverted, values)
}

pub(crate) fn pair(inverted: bool, kind: &str, value: &str) -> FilterEntry {
    FilterEntry::new(
        "Observable",
        inverted,
        vec![FilterValue::Pair(kind.to_owned(), value.to_owned())],
    )
}

/// Every alert a query lists, paging `limit` at a time to the end, in order, and the total each page gave.
pub(crate) async fn every_alert(
    service: &Service,
    actor: &Actor,
    query: &AlertQuery,
    limit: u32,
) -> (Vec<Uuid>, i64) {
    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    let mut total = None;
    loop {
        let page = service
            .alerts(actor, query, Some(limit), after.as_deref())
            .await
            .expect("lists");
        assert!(page.alerts.len() <= limit as usize);
        match total {
            None => total = Some(page.total),
            Some(total) => assert_eq!(page.total, total, "each page counts the same"),
        }
        seen.extend(page.alerts.iter().map(|alert| alert.id));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    (seen, total.unwrap_or(0))
}

pub(crate) async fn matching(
    service: &Service,
    actor: &Actor,
    filters: Vec<FilterEntry>,
) -> Vec<Uuid> {
    let query = AlertQuery {
        filters,
        ..AlertQuery::default()
    };
    let (mut ids, total) = every_alert(service, actor, &query, 2).await;
    assert_eq!(total, ids.len() as i64);
    ids.sort();
    ids
}

pub(crate) fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

pub(crate) fn saved_rows_query() -> &'static str {
    "SELECT row_to_json(f)::text FROM (SELECT id, user_id, screen, name, description, filters,
            quick_filter_order, quick_filter_indicator FROM service.saved_filters ORDER BY id) f"
}

pub(crate) async fn saved_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(saved_rows_query())
        .fetch_all(db.pool())
        .await
        .expect("reads")
}

pub(crate) fn new_filter(name: &str, filters: Vec<FilterEntry>) -> ace_service::NewSavedFilter {
    ace_service::NewSavedFilter {
        name: name.to_owned(),
        filters,
        ..ace_service::NewSavedFilter::default()
    }
}

/// An event named `name` on today's date with these alerts, written as ace3's GUI writes one: each
/// reference row the first by id, the risk level the first by value, as ace3's `add_to_event` takes them.
pub(crate) async fn event_with(db: &Db, name: &str, alerts: &[Uuid]) -> i64 {
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO events.events
             (creation_date, name, status_id, remediation_id, type_id, vector_id, risk_level_id,
              prevention_tool_id)
         VALUES (current_date, $1, (SELECT min(id) FROM events.statuses),
                 (SELECT min(id) FROM events.remediations), (SELECT min(id) FROM events.types),
                 (SELECT min(id) FROM events.vectors),
                 (SELECT id FROM events.risk_levels ORDER BY value LIMIT 1),
                 (SELECT min(id) FROM events.prevention_tools))
         RETURNING id",
    )
    .bind(name)
    .fetch_one(db.pool())
    .await
    .expect("makes an event");
    for alert in alerts {
        sqlx::query("INSERT INTO events.event_alerts (event_id, root_id) VALUES ($1, $2)")
            .bind(id)
            .bind(alert)
            .execute(db.pool())
            .await
            .expect("adds an alert");
    }
    id
}

pub(crate) async fn malware_named(db: &Db, name: &str) -> i32 {
    sqlx::query_scalar("INSERT INTO events.malware (name) VALUES ($1) RETURNING id")
        .bind(name)
        .fetch_one(db.pool())
        .await
        .expect("makes malware")
}

/// Every row an event write could touch, whole.
pub(crate) async fn event_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'event ' || row_to_json(e)::text FROM events.events e
         UNION ALL SELECT 'type ' || row_to_json(t)::text FROM events.threat_types t
         UNION ALL SELECT 'threat ' || row_to_json(m)::text FROM events.malware_threats m
         UNION ALL SELECT 'in event ' || row_to_json(a)::text FROM events.event_alerts a
         UNION ALL SELECT 'campaign ' || row_to_json(c)::text FROM events.campaigns c
         UNION ALL SELECT 'malware ' || row_to_json(w)::text FROM events.malware w
         UNION ALL SELECT 'event malware ' || row_to_json(em)::text FROM events.event_malware em
         UNION ALL SELECT 'tag ' || row_to_json(g)::text FROM events.event_tags g
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

pub(crate) fn at(text: &str) -> chrono::DateTime<chrono::Utc> {
    text.parse().expect("a time")
}

pub(crate) async fn command_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar("SELECT row_to_json(c)::text FROM queue.commands c ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads")
}

pub(crate) fn list_entry(kind: MatchKind, value: &str) -> NewListEntry {
    NewListEntry {
        kind,
        value: value.to_owned(),
        ignore_case: true,
        observable_type: None,
        note: String::new(),
        expires_at: None,
    }
}

/// Every list entry's id, list, match and value, and the lists' version.
pub(crate) async fn list_rows(db: &Db) -> (Vec<(i64, String, String, String)>, i64) {
    let rows = sqlx::query_as("SELECT id, list, match, value FROM lists.entries ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    let version = sqlx::query_scalar("SELECT version FROM lists.version")
        .fetch_one(db.pool())
        .await
        .expect("reads");
    (rows, version)
}

pub(crate) fn new_detection(kind: &str, value: &str) -> NewDetection {
    NewDetection {
        observable_type: kind.to_owned(),
        value: value.to_owned(),
        expires: DetectionExpiry::Default,
        context: None,
    }
}

/// The hunter, as `ace hunter` acts: the component migration 0034 grants.
pub(crate) fn hunter() -> Actor {
    Actor::Internal {
        id: Component::new("hunter").expect("valid"),
    }
}

pub(crate) fn loaded_hunt(path: &str) -> LoadedHuntRow {
    LoadedHuntRow {
        kind: "splunk".to_owned(),
        path: path.to_owned(),
        name: Some("hunt".to_owned()),
        uuid: Some("00000000-0000-0000-0000-00000000a001".to_owned()),
        enabled: Some(true),
        frequency: Some("00:10:00".to_owned()),
        error: None,
        svs: None,
    }
}

pub(crate) fn hunt_time(text: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(text)
        .expect("a time")
        .with_timezone(&chrono::Utc)
}

pub(crate) fn hunt_run(read: HuntState, submissions: Vec<HuntSubmission>) -> HuntRun {
    HuntRun {
        kind: "splunk".to_owned(),
        name: "hunt".to_owned(),
        uuid: "00000000-0000-0000-0000-00000000a001".to_owned(),
        at: hunt_time("2026-11-01T12:00:00Z"),
        read,
        state: HuntState {
            last_executed_time: Some(hunt_time("2026-11-01T12:00:00Z")),
            last_end_time: Some(hunt_time("2026-11-01T12:00:00Z")),
            last_alert_time: Some(hunt_time("2026-11-01T12:00:00Z")),
            last_alert_times: Default::default(),
        },
        window_start: Some(hunt_time("2026-11-01T11:50:00Z")),
        window_end: Some(hunt_time("2026-11-01T12:00:00Z")),
        submissions,
        suppressed: vec![],
        suppression: None,
    }
}

/// A hunt's submission as the hunter makes one: its detection on its signature_id observable.
pub(crate) fn hunt_submission() -> HuntSubmission {
    let mut signature = NewObservable::new(
        ObservableKind::SignatureId,
        "00000000-0000-0000-0000-00000000a001",
    );
    signature.detections.push(ace_results::Detection {
        description: "hunt hunt (splunk) matched".to_owned(),
        details: None,
        queue: None,
        signature_uuid: Some("00000000-0000-0000-0000-00000000a001".to_owned()),
        signature_version: Some("unknown".to_owned()),
        signature_family: Some("hunt".to_owned()),
    });
    let mut ip = NewObservable::new(ObservableKind::Ip, "10.1.2.3");
    ip.display_type = Some("Source IP".to_owned());
    HuntSubmission {
        submission: Submission {
            description: "hunt: vpn".to_owned(),
            analysis_mode: Some("correlation".to_owned()),
            event_time: Some(hunt_time("2026-11-01T11:55:00Z")),
            observables: vec![],
            file_yara_meta: Default::default(),
        },
        origin: ace_core::submit::Origin {
            event_time_from_query: true,
            observables: vec![ip, signature],
            details: Some(json!({"alert_type": "hunter - splunk", "queue": "default"})),
            queue: None,
            pivot_links: Vec::new(),
            tags: Vec::new(),
        },
        dedup_key: None,
        suppression_key: None,
        group_value: None,
        events: 1,
        files: vec![],
    }
}

pub(crate) fn alerted(
    keys: &[&str],
    at: &str,
) -> std::collections::BTreeMap<String, chrono::DateTime<chrono::Utc>> {
    keys.iter()
        .map(|k| ((*k).to_owned(), hunt_time(at)))
        .collect()
}

pub(crate) fn validation() -> HuntValidation {
    HuntValidation {
        target: "hunts/splunk/x.yaml".to_owned(),
        kind: Some("splunk".to_owned()),
        name: Some("x".to_owned()),
        uuid: Some("u".to_owned()),
        valid: true,
        error: None,
        events: Some(2),
        roots: 1,
    }
}

pub(crate) fn test_target(value: &str) -> TargetKey {
    TargetKey {
        remediator: "test".to_owned(),
        observable_type: "test".to_owned(),
        observable_value: value.to_owned(),
    }
}

/// Every action's row and its tries, for a write that must change nothing.
pub(crate) async fn action_rows(db: &Db) -> (Vec<(i64, String, Option<String>)>, i64, i64) {
    let rows = sqlx::query_as("SELECT id, status, result FROM queue.actions ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads");
    let attempts: i64 = sqlx::query_scalar("SELECT count(*) FROM queue.action_attempts")
        .fetch_one(db.pool())
        .await
        .expect("reads");
    let holds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM store.holds WHERE holder_kind = 'file_collection'",
    )
    .fetch_one(db.pool())
    .await
    .expect("reads");
    (rows, attempts, holds)
}

/// Ends an action's try as a pool would have, by hand.
pub(crate) async fn complete(db: &Db, id: i64, result: &str) {
    sqlx::query(
        "UPDATE queue.actions SET status = 'COMPLETED', result = $2, updated_at = now(),
                attempts = attempts + 1, restore_key = CASE WHEN kind = 'remediation' THEN 'key-' || id END
         WHERE id = $1",
    )
    .bind(id)
    .bind(result)
    .execute(db.pool())
    .await
    .expect("completes");
}

pub(crate) struct ActionFixtures {
    pub(crate) pending: i64,
    pub(crate) removed: i64,
    pub(crate) collection: i64,
    /// A collection that succeeded with a file it holds.
    pub(crate) collected: i64,
}

/// A pending remediation, a removal that succeeded, a pending collection, and a collection past its
/// retention whose file a prune would let go.
pub(crate) async fn action_fixtures(db: &Db, service: &Service, actor: &Actor) -> ActionFixtures {
    let queued = service
        .queue_remediations(
            actor,
            RemediationAction::Remove,
            &[test_target("DELAYED"), test_target("SUCCESS")],
        )
        .await
        .expect("queues");
    complete(db, queued[1].id, "SUCCESS").await;
    let collection = collection(db, None, "h1@C:\\a.exe").await;
    let old = collection_with_file(db, "h2@C:\\b.exe", &"c".repeat(64), 8).await;
    ActionFixtures {
        pending: queued[0].id,
        removed: queued[1].id,
        collection,
        collected: old,
    }
}

/// A file collection requested by `root`, or by no alert.
pub(crate) async fn collection(db: &Db, root: Option<Uuid>, value: &str) -> i64 {
    let mut tx = db.begin().await.expect("begins");
    let requested = match root {
        Some(root) => {
            let mut locked = ace_core::queue::lock_root(&mut tx, root)
                .await
                .expect("locks");
            ace_core::actions::request_collection(
                &mut locked,
                &test_actions(),
                &ace_core::actions::NewCollection {
                    handler: "edr",
                    observable_type: "file_location",
                    observable_value: value,
                    requested_by: None,
                    user: None,
                },
            )
            .await
            .expect("requests")
        }
        None => {
            let caller = serde_json::json!({"kind": "user", "id": Uuid::nil()});
            ace_core::actions::ask_for_collection(
                &mut tx,
                &test_actions(),
                &ace_core::actions::CollectionRequest {
                    handler: "edr",
                    observable_type: "file_location",
                    observable_value: value,
                    roots: &[],
                    requested_by: &caller,
                    user: None,
                },
            )
            .await
            .expect("requests")
            .0
        }
    };
    tx.commit().await.expect("commits");
    requested.id()
}

/// A collection that completed `days` ago with a file it and nothing else holds.
pub(crate) async fn collection_with_file(db: &Db, value: &str, sha256: &str, days: i32) -> i64 {
    let id = collection(db, None, value).await;
    sqlx::query(
        "INSERT INTO store.objects (pool, sha256, size) VALUES ('alert_files', $1, 1)
         ON CONFLICT DO NOTHING",
    )
    .bind(sha256)
    .execute(db.pool())
    .await
    .expect("an object");
    sqlx::query(
        "UPDATE queue.actions SET status = 'COMPLETED', result = 'SUCCESS', attempts = 1,
                updated_at = now() - make_interval(days => $2), file_sha256 = $3, file_size = 1,
                file_name = 'b.exe'
         WHERE id = $1",
    )
    .bind(id)
    .bind(days)
    .bind(sha256)
    .execute(db.pool())
    .await
    .expect("completes");
    sqlx::query(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id)
         VALUES ('alert_files', $1, 'file_collection', $2)",
    )
    .bind(sha256)
    .bind(id.to_string())
    .execute(db.pool())
    .await
    .expect("a hold");
    id
}

pub(crate) fn collection_ask(value: &str, alerts: &[Uuid]) -> ace_service::CollectionAsk {
    ace_service::CollectionAsk {
        collector: "edr".to_owned(),
        observable_type: "file_location".to_owned(),
        observable_value: value.to_owned(),
        alerts: alerts.to_vec(),
    }
}

/// `alert`, made an alert.
pub(crate) async fn an_alert(db: &Db) -> Uuid {
    let root = alert(db).await;
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    root
}

pub(crate) fn ace(
    action: &str,
    status: &str,
    result: Option<&str>,
) -> ace_service::CoverageRemediation {
    ace_service::CoverageRemediation {
        action: Some(action.to_owned()),
        status: status.to_owned(),
        result: result.map(str::to_owned),
    }
}

pub(crate) const SIG_A: &str = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

pub(crate) const SIG_B: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

/// A detection of a fixture: the fqdn it's on, None for one on the alert itself, its signature and its
/// description.
pub(crate) type Detected = (Option<&'static str>, &'static str, &'static str);

/// test_store.py's `MULTI`: one generic rule on two fqdns, and a phish kit's on the alert itself.
pub(crate) const MULTI: &[Detected] = &[
    (Some("one.example.com"), SIG_A, "generic logo rule"),
    (Some("two.example.com"), SIG_A, "generic logo rule"),
    (None, SIG_B, "phish kit"),
];

/// test_effective.py's `SINGLE` and `MULTI`.
pub(crate) const ONE_SIGNATURE: &[Detected] = &[
    (Some("one.example.com"), SIG_A, "d1"),
    (Some("two.example.com"), SIG_A, "d1"),
];

pub(crate) const TWO_SIGNATURES: &[Detected] =
    &[(Some("one.example.com"), SIG_A, "d1"), (None, SIG_B, "d2")];

pub(crate) const TEST_ACTOR_JSON: &str = r#"{"kind": "internal", "id": "test"}"#;

/// ace3's `insert_alert_with_detections`: an alert with these detections, in order, and this disposition.
pub(crate) async fn verdict_alert(
    db: &Db,
    detections: &[Detected],
    disposition: Option<&str>,
) -> (Uuid, Vec<i64>) {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    let mut ids = Vec::new();
    for (fqdn, signature, description) in detections {
        let observable = match fqdn {
            Some(fqdn) => Some(
                tree::upsert_observable(
                    &mut tx,
                    root.id,
                    &NewObservable::new(ObservableKind::Fqdn, *fqdn),
                )
                .await
                .expect("adds")
                .id
                .0,
            ),
            None => None,
        };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO analysis.detections (root_id, observable_id, description, signature_uuid)
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(root.id)
        .bind(observable)
        .bind(description)
        .bind(signature)
        .fetch_one(tx.conn())
        .await
        .expect("a detection");
        ids.push(id);
    }
    tx.commit().await.expect("commits");
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    set_disposition_row(db, root.id, disposition).await;
    (root.id, ids)
}

/// Sets a disposition as a row, without the service, for a fixture.
pub(crate) async fn set_disposition_row(db: &Db, root: Uuid, disposition: Option<&str>) {
    sqlx::query(
        "UPDATE analysis.roots SET disposition = $2,
             dispositioned_by = CASE WHEN $2::text IS NULL THEN NULL ELSE $3::jsonb END
         WHERE id = $1",
    )
    .bind(root)
    .bind(disposition)
    .bind(TEST_ACTOR_JSON)
    .execute(db.pool())
    .await
    .expect("sets the disposition");
}

/// ace3's `_override`: a stored verdict written directly, past every check.
pub(crate) async fn store_verdict(db: &Db, root: Uuid, detection: i64, verdict: &str) {
    sqlx::query(
        "INSERT INTO analysis.detection_verdicts (detection_id, root_id, signature_uuid, verdict, set_by)
         VALUES ($1, $2, 'x', $3, $4::jsonb)",
    )
    .bind(detection)
    .bind(root)
    .bind(verdict)
    .bind(TEST_ACTOR_JSON)
    .execute(db.pool())
    .await
    .expect("stores a verdict");
}

/// ace3's `_stored`: the alert's stored verdicts by detection.
pub(crate) async fn stored_verdicts(db: &Db, root: Uuid) -> BTreeSet<(i64, String)> {
    sqlx::query_as(
        "SELECT detection_id, verdict FROM analysis.detection_verdicts WHERE root_id = $1",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads")
    .into_iter()
    .collect()
}

/// ace3's `_history`: (detection, old, new) in order.
pub(crate) async fn verdict_history(
    db: &Db,
    root: Uuid,
) -> Vec<(i64, Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT detection_id, old_verdict, new_verdict FROM analysis.detection_verdict_history
         WHERE root_id = $1 ORDER BY id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// ace3's `list_alert_detection_points`.
pub(crate) async fn verdict_rows(
    service: &Service,
    actor: &Actor,
    root: Uuid,
) -> Vec<ace_service::DetectionPoint> {
    service
        .detection_points(
            actor,
            &DetectionPointFilter {
                alert: Some(root),
                ..DetectionPointFilter::default()
            },
            None,
            None,
        )
        .await
        .expect("lists")
        .detections
}

pub(crate) fn targets(root: Uuid, ids: &[i64]) -> Vec<(Uuid, i64)> {
    ids.iter().map(|id| (root, *id)).collect()
}

pub(crate) fn conflict(result: Result<impl std::fmt::Debug, ServiceError>) -> String {
    match result {
        Err(ServiceError::Conflict(why)) => why,
        other => panic!("not a conflict: {other:?}"),
    }
}

/// conftest.py's `attribute_to_run`'s test.
pub(crate) const SVS_TEST_GUID: &str = "dddddddd-4444-4444-8444-444444444444";

/// A run as a fixture names it.
#[derive(Debug, Clone)]
pub(crate) struct TestRun {
    pub(crate) id: i64,
    pub(crate) uuid: Uuid,
    pub(crate) marker: String,
}

/// conftest.py's `add_catalog_test`: a test in the Atomic Red Team catalog, as the catalog stores one.
pub(crate) async fn add_catalog_test(db: &Db, guid: &str, name: &str) {
    sqlx::query(
        "INSERT INTO svs.catalog_tests
             (guid, repository, technique, technique_name, name, description, platforms, executor,
              test, content_hash, commit, path)
         VALUES ($1::uuid, 'atomic-red-team', 'T1059.001', 'T1059.001 name', $2, $2 || ' does a thing',
                 '{windows}', 'powershell', '{}', repeat('0', 64), repeat('a', 40),
                 'atomics/T1059.001/T1059.001.yaml')
         ON CONFLICT (guid) DO NOTHING",
    )
    .bind(guid)
    .bind(name)
    .execute(db.pool())
    .await
    .expect("adds a catalog test");
}

/// conftest.py's `attribute_to_run`: a new run in `state` of its test, with `detection` of `root`
/// attributed to it by a marker, as the core's SVS hook would have.
pub(crate) async fn attribute_to_run(
    db: &Db,
    root: Uuid,
    detection: i64,
    state: RunState,
) -> TestRun {
    add_catalog_test(db, SVS_TEST_GUID, "PowerShell download").await;
    let marker = ace_core::svs::markers::new_marker();
    let (id, uuid): (i64, Uuid) = sqlx::query_as(
        "INSERT INTO svs.runs
             (uuid, test_guid, platform, test_content_hash, catalog_commit, state, marker, launcher,
              observation_seconds, attribution_seconds)
         VALUES (gen_random_uuid(), $1::uuid, 'windows', repeat('0', 64), repeat('a', 40), $2, $3,
                 'art', 3600, 90000)
         RETURNING id, uuid",
    )
    .bind(SVS_TEST_GUID)
    .bind(state)
    .bind(&marker)
    .fetch_one(db.pool())
    .await
    .expect("adds a run");
    attribute(db, id, root, detection, false).await;
    TestRun { id, uuid, marker }
}

/// test_alert_status.py's `_attribute`: another attribution of `detection` to the run, held or removed.
pub(crate) async fn attribute(db: &Db, run: i64, root: Uuid, detection: i64, removed: bool) {
    sqlx::query(
        "INSERT INTO svs.attributions
             (run_id, root_id, detection_id, confidence, source, actor, removed_at, removed_by)
         VALUES ($1, $2, $3, 'marker', 'router', '{\"kind\": \"internal\", \"id\": \"svs\"}',
                 CASE WHEN $4 THEN now() END,
                 CASE WHEN $4 THEN '{\"kind\": \"internal\", \"id\": \"svs\"}'::jsonb END)",
    )
    .bind(run)
    .bind(root)
    .bind(detection)
    .bind(removed)
    .execute(db.pool())
    .await
    .expect("attributes");
}

/// test_alert_status.py's `_mismatch`: a marker mismatch detection on the alert, its details naming the
/// marker and how it disagrees unless `details` says otherwise.
pub(crate) async fn mismatch_detection(
    db: &Db,
    root: Uuid,
    marker: &str,
    result: &str,
    details: Option<Value>,
) {
    let details = details.unwrap_or_else(|| json!({"marker": marker, "result": result}));
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, description, details, signature_uuid)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(root)
    .bind(format!(
        "SVS test run marker {marker} does not match its run"
    ))
    .bind(details)
    .bind(MARKER_MISMATCH_SIGNATURE)
    .execute(db.pool())
    .await
    .expect("adds a mismatch");
}

pub(crate) const SVS_SIGNATURE: &str = "6f3a1b2c-1111-2222-3333-444455556666";

/// An alert with `count` detections on itself, test_alert_status.py's `_detections`.
pub(crate) async fn svs_alert(db: &Db, count: usize) -> (Uuid, Vec<i64>) {
    const ONE: &[Detected] = &[(None, SVS_SIGNATURE, "detection a")];
    const TWO: &[Detected] = &[
        (None, SVS_SIGNATURE, "detection a"),
        (None, SVS_SIGNATURE, "detection b"),
    ];
    verdict_alert(db, if count == 1 { ONE } else { TWO }, None).await
}

pub(crate) fn run_ref(run: &TestRun, state: RunState) -> RunRef {
    RunRef {
        uuid: run.uuid,
        state,
        test_guid: SVS_TEST_GUID.parse().expect("a uuid"),
        test_name: Some("PowerShell download".to_owned()),
    }
}

pub(crate) async fn svs_view(db: &Db, root: Uuid) -> Option<AlertSvsView> {
    service(db)
        .alert_svs_view(&admin(db).await, root)
        .await
        .expect("reads")
}

/// Every test host's row, for the audit failure test.
pub(crate) async fn test_host_rows(db: &Db) -> Vec<(i64, String, Vec<String>)> {
    sqlx::query_as("SELECT id, hostname, usernames FROM svs.test_hosts ORDER BY id")
        .fetch_all(db.pool())
        .await
        .expect("reads")
}

pub(crate) fn host_fields(
    hostname: &str,
    usernames: &[&str],
    platform: Option<&str>,
) -> HostFields {
    HostFields {
        usernames: usernames.iter().map(|name| (*name).to_owned()).collect(),
        platform: platform.map(str::to_owned),
        ..HostFields::new(hostname)
    }
}

pub(crate) const RULE_UUID: &str = "7d1c2a4e-5b6f-4c3d-9e8f-0a1b2c3d4e5f";

pub(crate) const OTHER_RULE_UUID: &str = "1e2d3c4b-5a69-4788-9a0b-1c2d3e4f5a6b";

pub(crate) const SVS_COMMIT: &str = "cccccccccccccccccccccccccccccccccccccccc";

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The detection the YARA module leaves on a file for one match, with its structured details.
pub(crate) async fn yara_detection(
    db: &Db,
    root: Uuid,
    observable: i64,
    sha256: &str,
    rule: &str,
    rule_uuid: &str,
    version: &str,
) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO analysis.detections
             (root_id, observable_id, description, details, signature_uuid, signature_version,
              signature_family)
         VALUES ($1, $2, $3, $4, $5, $6, 'yara') RETURNING id",
    )
    .bind(root)
    .bind(observable)
    .bind(format!("{sha256} matched yara rule {rule}"))
    .bind(json!({"sha256": sha256, "rule": rule, "namespace": "unittest", "rule_uuid": rule_uuid}))
    .bind(rule_uuid)
    .bind(version)
    .fetch_one(db.pool())
    .await
    .expect("a detection")
}

/// A file observable of `sha256` at `path` in a root, without its bytes.
pub(crate) async fn file_observable(db: &Db, root: Uuid, path: &str, sha256: &str) -> i64 {
    let mut tx = db.begin().await.expect("begins");
    let id = tree::upsert_observable(
        &mut tx,
        root,
        &NewObservable::new(ObservableKind::File, sha256),
    )
    .await
    .expect("adds")
    .id;
    tree::add_file_at(&mut tx, root, id, path, &[], None, 1)
        .await
        .expect("adds its path");
    tx.commit().await.expect("commits");
    id.0
}

/// How a fixture capture differs from a stored one with a record.
#[derive(Debug, Clone)]
pub(crate) struct CaptureRow {
    pub(crate) state: &'static str,
    pub(crate) missing_reason: Option<&'static str>,
    pub(crate) rule_name: &'static str,
    pub(crate) file_path: &'static str,
    pub(crate) file_size: Option<i64>,
    pub(crate) signature_version: &'static str,
    pub(crate) created_at: chrono::DateTime<chrono::Utc>,
}

impl Default for CaptureRow {
    fn default() -> Self {
        CaptureRow {
            state: "stored",
            missing_reason: None,
            rule_name: "svs_rule",
            file_path: "sample.bin",
            file_size: Some(10),
            signature_version: SVS_COMMIT,
            created_at: chrono::Utc::now(),
        }
    }
}

/// ace3's `insert_capture`: a capture row as a capture would leave it, with no bytes in the pool unless
/// the caller put them. Returns its id.
pub(crate) async fn insert_capture(
    db: &Db,
    root: Uuid,
    sha256: &str,
    rule_uuid: &str,
    row: CaptureRow,
) -> i64 {
    let stored = row.state == "stored";
    let record = (stored && row.missing_reason.is_none()).then(|| json!({"rule": row.rule_name}));
    sqlx::query_scalar(
        "INSERT INTO svs.yara_captures
             (root_id, sha256, rule_uuid, rule_name, namespace, signature_version, file_path,
              file_size, state, missing_reason, record, created_at, stored_at)
         VALUES ($1, $2, $3, $4, 'unittest', $5, $6, $7, $8, $9, $10, $11,
                 CASE WHEN $8 = 'stored' THEN $11 END)
         RETURNING id",
    )
    .bind(root)
    .bind(sha256)
    .bind(rule_uuid)
    .bind(row.rule_name)
    .bind(row.signature_version)
    .bind(row.file_path)
    .bind(row.file_size)
    .bind(row.state)
    .bind(row.missing_reason)
    .bind(record)
    .bind(row.created_at)
    .fetch_one(db.pool())
    .await
    .expect("a capture")
}

/// ace3's `graded_alert`: an alert whose files YARA matched, its disposition set and, unless `capture` is
/// false, a capture row per (file, rule). `files` names each file and the rules that matched it;
/// `contents` gives a file's bytes (the same bytes under two names are one sha256). Returns the alert and
/// each file's sha256 by name.
pub(crate) async fn graded_alert(
    db: &Db,
    disposition: Option<&str>,
    files: &[(&'static str, &[&str])],
    contents: &[(&str, &[u8])],
    capture: bool,
) -> (Uuid, BTreeMap<&'static str, String>) {
    let root = NewRoot::new("correlation");
    let mut tx = db.begin().await.expect("begins");
    tree::create_root(&mut tx, &root).await.expect("creates");
    tx.commit().await.expect("commits");
    let mut shas = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (name, rules) in files {
        let bytes = contents
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, b)| b.to_vec())
            .unwrap_or_else(|| format!("svs sample {}", Uuid::new_v4()).into_bytes());
        let sha256 = sha256_hex(&bytes);
        let observable = file_observable(db, root.id, name, &sha256).await;
        for (index, rule_uuid) in rules.iter().enumerate() {
            // a second name of the same bytes is the same observable, which the YARA module scans once
            if seen.insert((sha256.clone(), (*rule_uuid).to_owned())) {
                yara_detection(
                    db,
                    root.id,
                    observable,
                    &sha256,
                    &format!("svs_rule_{index}"),
                    rule_uuid,
                    SVS_COMMIT,
                )
                .await;
                if capture {
                    insert_capture(
                        db,
                        root.id,
                        &sha256,
                        rule_uuid,
                        CaptureRow {
                            file_path: name,
                            ..CaptureRow::default()
                        },
                    )
                    .await;
                }
            }
        }
        shas.insert(*name, sha256);
    }
    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(root.id)
        .execute(db.pool())
        .await
        .expect("makes it an alert");
    set_disposition_row(db, root.id, disposition).await;
    (root.id, shas)
}

/// The detection of `rule_uuid` on the file of `sha256` in `root`: ace3's `_hash_of`.
pub(crate) async fn detection_of(db: &Db, root: Uuid, sha256: &str, rule_uuid: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT d.id FROM analysis.detections d
         JOIN analysis.observables o ON o.root_id = d.root_id AND o.id = d.observable_id
         WHERE d.root_id = $1 AND o.value = $2 AND d.signature_uuid = $3",
    )
    .bind(root)
    .bind(sha256)
    .bind(rule_uuid)
    .fetch_one(db.pool())
    .await
    .expect("the detection")
}

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct CaptureView {
    pub(crate) id: i64,
    pub(crate) root_id: Uuid,
    pub(crate) observable_id: Option<i64>,
    pub(crate) sha256: String,
    pub(crate) rule_uuid: String,
    pub(crate) rule_name: String,
    pub(crate) namespace: Option<String>,
    pub(crate) signature_version: String,
    pub(crate) file_path: String,
    pub(crate) file_size: Option<i64>,
    pub(crate) yara_meta_tags: Vec<String>,
    pub(crate) state: String,
    pub(crate) missing_reason: Option<String>,
    pub(crate) record: Option<Value>,
    pub(crate) match_summary: Option<Value>,
    pub(crate) yara_version: Option<String>,
    pub(crate) stored_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// ace3's `capture_rows`, of one file.
pub(crate) async fn capture_rows(db: &Db, sha256: &str) -> Vec<CaptureView> {
    sqlx::query_as(
        "SELECT id, root_id, observable_id, sha256, rule_uuid, rule_name, namespace,
                signature_version, file_path, file_size, yara_meta_tags, state, missing_reason,
                record, match_summary, yara_version, stored_at
         FROM svs.yara_captures WHERE sha256 = $1 ORDER BY id",
    )
    .bind(sha256)
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

pub(crate) fn not_found<T: std::fmt::Debug>(result: Result<T, ServiceError>) -> String {
    match result {
        Err(ServiceError::NotFound(why)) => why,
        other => panic!("not a NotFound: {other:?}"),
    }
}

/// A file captured for each rule, its bytes in the pool held by each capture as capture holds them, as
/// ace3's `_stored_sample`. Returns its sha256.
pub(crate) async fn stored_sample(
    db: &Db,
    bucket: &Bucket,
    rules: &[&str],
    content: &[u8],
) -> String {
    let (root, files) = graded_alert(
        db,
        Some("DELIVERY"),
        &[("a.bin", rules)],
        &[("a.bin", content)],
        true,
    )
    .await;
    let sha256 = files["a.bin"].clone();
    let spooled = bucket.store().spool_bytes(content).await.expect("spools");
    for row in capture_rows(db, &sha256).await {
        if row.root_id != root {
            continue;
        }
        let mut tx = db.begin().await.expect("begins");
        bucket
            .put_in(&mut tx, SVS_SAMPLES, &spooled, Some(&capture_hold(row.id)))
            .await
            .expect("puts");
        tx.commit().await.expect("commits");
    }
    sha256
}

/// A DELIVERY alert's sample of two rules, and the detection of `RULE_UUID` on its file.
pub(crate) async fn audited_sample(db: &Db) -> (Uuid, String, i64) {
    let (root, files) = graded_alert(
        db,
        Some("DELIVERY"),
        &[("a.bin", &[RULE_UUID, OTHER_RULE_UUID])],
        &[],
        true,
    )
    .await;
    let sha256 = files["a.bin"].clone();
    let detection = detection_of(db, root, &sha256, RULE_UUID).await;
    (root, sha256, detection)
}

/// Every sample's captures, retirements and deletions, and the verdicts on detections, as text.
pub(crate) async fn sample_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'capture ' || row_to_json(c)::text FROM svs.yara_captures c
         UNION ALL SELECT 'retirement ' || row_to_json(r)::text FROM svs.sample_retirements r
         UNION ALL SELECT 'deletion ' || row_to_json(d)::text FROM svs.sample_deletions d
         UNION ALL SELECT 'verdict ' || row_to_json(v)::text FROM analysis.detection_verdicts v
         UNION ALL SELECT 'hold ' || row_to_json(h)::text FROM store.holds h WHERE h.pool = 'svs_samples'
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

pub(crate) fn denied<T: std::fmt::Debug>(result: Result<T, ServiceError>) -> String {
    match result {
        Err(ServiceError::PermissionDenied { permission, .. }) => permission.to_string(),
        other => panic!("not refused: {other:?}"),
    }
}

pub(crate) const REPOSITORY: &str = "svs_rules";

pub(crate) fn validation_base() -> String {
    "a".repeat(40)
}

pub(crate) fn validation_head() -> String {
    "b".repeat(40)
}

/// ace3's `svs_repository`: a rule repository SVS may validate, its rules in its `yara` directory, and the
/// settings that name it, with a mirror and a work directory of their own.
pub(crate) struct SvsRepository {
    pub(crate) repo: RuleRepo,
    pub(crate) config: svs_yara::ValidationConfig,
    pub(crate) tmp: tempfile::TempDir,
}

pub(crate) fn svs_repository_with(
    change: impl FnOnce(&mut ace_sdk::SvsYaraSection),
) -> SvsRepository {
    // the work directory has no '.' in its path
    let tmp = tempfile::Builder::new()
        .prefix("svsrepo")
        .tempdir_in("/tmp")
        .expect("a directory");
    let repo = RuleRepo::new(&tmp.path().join("repo"));
    let mut section = ace_sdk::SvsYaraSection {
        repositories: [(
            REPOSITORY.to_owned(),
            ace_sdk::SvsRepository {
                url: repo.origin.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                signature_dir: "yara".to_owned(),
                ssh_key: None,
            },
        )]
        .into(),
        mirror_dir: Some(tmp.path().join("mirrors")),
        work_dir: Some(tmp.path().join("work")),
        ..ace_sdk::SvsYaraSection::default()
    };
    change(&mut section);
    let config = svs_yara::ValidationConfig::from_section(&section).expect("valid settings");
    SvsRepository { repo, config, tmp }
}

pub(crate) fn svs_repository() -> SvsRepository {
    svs_repository_with(|_| {})
}

impl SvsRepository {
    pub(crate) fn work_dirs(&self) -> Vec<PathBuf> {
        match std::fs::read_dir(self.tmp.path().join("work")) {
            Ok(entries) => entries.flatten().map(|e| e.path()).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub(crate) fn commit(&self, files: &[(&str, &str)], branch: &str) -> String {
        self.repo.commit(files, branch)
    }
}

pub(crate) fn classes() -> (Vec<String>, Vec<String>) {
    ace_service::Dispositions::ace3().classes().lists()
}

pub(crate) fn validating(db: &Db, repo: &SvsRepository) -> Service {
    service(db).with_validation(repo.config.clone())
}

pub(crate) fn workers(
    db: &Db,
    repo: &SvsRepository,
    replay: Arc<dyn Replay>,
) -> svs_queue::Workers {
    let (tp, fp) = classes();
    svs_queue::Workers {
        db: db.clone(),
        config: repo.config.clone(),
        replay,
        tp,
        fp,
        node: "node1".to_owned(),
    }
}

/// ace3's `stored_sample`: a file YARA matched for each of `rules` on an alert with this disposition,
/// captured as `name`, its bytes in the `svs_samples` pool held by each capture. Returns its sha256.
pub(crate) async fn sample_named(
    db: &Db,
    bucket: &Bucket,
    disposition: &str,
    content: &[u8],
    rules: &[&str],
    name: &'static str,
) -> String {
    let (_, files) = graded_alert(
        db,
        Some(disposition),
        &[(name, rules)],
        &[(name, content)],
        true,
    )
    .await;
    let sha256 = files[name].clone();
    put_held(db, bucket, content, &sha256).await;
    sha256
}

/// The bytes in the pool, held by every capture of their sha256 that holds nothing yet.
pub(crate) async fn put_held(db: &Db, bucket: &Bucket, content: &[u8], sha256: &str) {
    let spooled = bucket.store().spool_bytes(content).await.expect("spools");
    for row in capture_rows(db, sha256).await {
        let mut tx = db.begin().await.expect("begins");
        bucket
            .put_in(
                &mut tx,
                ace_core::svs::samples::SVS_SAMPLES,
                &spooled,
                Some(&ace_core::svs::samples::capture_hold(row.id)),
            )
            .await
            .expect("puts");
        tx.commit().await.expect("commits");
    }
}

pub(crate) fn ask(base: &str, head: &str) -> ValidationAsk {
    ValidationAsk {
        repository: REPOSITORY.to_owned(),
        base_sha: base.to_owned(),
        head_sha: head.to_owned(),
        branch: "feature".to_owned(),
        pr_url: Some("https://git.example/pr/1".to_owned()),
    }
}

pub(crate) async fn request_validation(
    db: &Db,
    repo: &SvsRepository,
    base: &str,
    head: &str,
) -> (Uuid, bool) {
    let (status, created) = validating(db, repo)
        .request_svs_validation(&admin(db).await, &ask(base, head))
        .await
        .expect("requests");
    (status.uuid, created)
}

pub(crate) const LEASE: Duration = Duration::from_secs(300);

pub(crate) async fn claim_one(db: &Db, node: &str) -> Option<svs_queue::Claim> {
    svs_queue::claim(db, node, LEASE, 3).await.expect("claims")
}

/// Claims `uuid`, whatever else waits: it's made the oldest first.
pub(crate) async fn claim_this(db: &Db, uuid: Uuid) -> svs_queue::Claim {
    sqlx::query(
        "UPDATE svs.validations SET created_at = created_at - interval '100 years' WHERE uuid = $1",
    )
    .bind(uuid)
    .execute(db.pool())
    .await
    .expect("makes it the oldest");
    let claimed = claim_one(db, "node1").await.expect("a claim");
    assert_eq!(claimed.uuid, uuid);
    claimed
}

pub(crate) fn result_row(category: ValidationCategory, sha256: &str) -> svs_yara::diff::ResultRow {
    svs_yara::diff::ResultRow {
        sha256: sha256.to_owned(),
        rule_uuid: RULE_UUID.to_owned(),
        rule_name: "svs_rule".to_owned(),
        namespace: Some("acme".to_owned()),
        label: Some("tp".to_owned()),
        label_source: Some("inherited_single".to_owned()),
        base: ValidationOutcome::Match,
        head: ValidationOutcome::Miss,
        raw_base: true,
        raw_head: false,
        category,
        note: None,
    }
}

/// A replay result as the replay returns one, compared, with `rows`.
pub(crate) fn replay_result(
    rows: Vec<svs_yara::diff::ResultRow>,
    file_errors: Vec<svs_yara::replay::FileError>,
) -> ReplayResult {
    let mut result = ReplayResult::new(REPOSITORY, &validation_base(), &validation_head());
    let mut counts = BTreeMap::new();
    for row in &rows {
        *counts.entry(row.category).or_default() += 1;
    }
    result.counts = ReplayResult::all_counts(&counts);
    result.rows = rows;
    result.head.file_errors = file_errors;
    result.diffed = true;
    result
}

pub(crate) fn rules(parts: &[String]) -> String {
    parts.concat()
}

pub(crate) fn uuids(n: usize) -> Vec<String> {
    (0..n).map(|_| Uuid::new_v4().to_string()).collect()
}

/// The sample `completed_validation`'s corpus skipped.
pub(crate) fn skipped_sha256() -> String {
    "ef".repeat(32)
}

/// A completed validation of BASE..head whose report lists `rows`, as ace3's API tests make one.
pub(crate) async fn completed_validation(
    db: &Db,
    repo: &SvsRepository,
    head: &str,
    rows: Vec<svs_yara::diff::ResultRow>,
) -> Uuid {
    let (uuid, _) = request_validation(db, repo, &validation_base(), head).await;
    let claimed = claim_this(db, uuid).await;
    let mut result = replay_result(
        rows,
        vec![svs_yara::replay::FileError {
            file: "yara/acme/broken.yar".to_owned(),
            namespace: "acme".to_owned(),
            error: "syntax error".to_owned(),
            dropped: vec![],
        }],
    );
    result.head_sha = head.to_owned();
    result.skipped = vec![svs_yara::corpus::Skipped {
        sha256: skipped_sha256(),
        file_path: Some("files/payroll-2026.xlsm".to_owned()),
        reason: "unsafe_path".to_owned(),
        detail: String::new(),
    }];
    svs_queue::complete(db, &claimed, &result, "v", "f")
        .await
        .expect("completes");
    uuid
}

/// Every validation and result row, as text, for the audit failure test.
pub(crate) async fn validation_rows(db: &Db) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'validation ' || row_to_json(v)::text FROM svs.validations v
         UNION ALL SELECT 'result ' || row_to_json(r)::text FROM svs.validation_results r
         ORDER BY 1",
    )
    .fetch_all(db.pool())
    .await
    .expect("reads")
}

/// An observable's id in a root, by its value.
pub(crate) async fn observable_id(db: &Db, root: Uuid, value: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM analysis.observables WHERE root_id = $1 AND value = $2")
        .bind(root)
        .bind(value)
        .fetch_one(db.pool())
        .await
        .expect("the observable")
}

/// An observable's directives, its root's mode and the root's tasks, which adding a directive changes.
pub(crate) async fn directive_state(
    db: &Db,
    root: Uuid,
    observable: i64,
) -> (Vec<String>, String, Vec<String>) {
    let directives: Vec<String> =
        sqlx::query_scalar("SELECT directives FROM analysis.observables WHERE id = $1")
            .bind(observable)
            .fetch_one(db.pool())
            .await
            .expect("reads");
    let tasks: Vec<String> = sqlx::query_scalar(
        "SELECT module || ':' || state::text FROM queue.tasks WHERE root_id = $1 ORDER BY id",
    )
    .bind(root)
    .fetch_all(db.pool())
    .await
    .expect("reads");
    let mode: String = sqlx::query_scalar("SELECT analysis_mode FROM analysis.roots WHERE id = $1")
        .bind(root)
        .fetch_one(db.pool())
        .await
        .expect("reads");
    (directives, mode, tasks)
}
