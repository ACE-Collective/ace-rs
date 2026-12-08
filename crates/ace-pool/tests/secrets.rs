//! PLAN.md 2.24's Done check: a pool resolves only the secrets its own modules' manifests
//! declare (ace3 #1009). Two pools start from one site overlay that names a source for every
//! secret, and the environment holds them all. The resolver pool, which runs the example
//! resolver, reads only `resolver_token`; the Splunk pool reads only the Splunk module's two.
//! Neither asks for the other's variable or file, and each one's startup log lists only its
//! own. A resolver task then runs through the lease API with the secret its pool resolved.

use crate::common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ace_mod_splunk::SplunkAnalyzer;
use ace_pool::client::LeaseClient;
use ace_pool::modules::{Modules, Registry};
use ace_pool::pool::{AsyncPool, PoolDefinition};
use ace_sdk::Overlay;
use ace_sdk::example::{RESOLVER_MANIFEST, Resolver};
use tokio_util::sync::CancellationToken;

use common::{Core, TOKEN, root_with_tasks, task_of, wait_until_idle};

/// What starting a pool did: its modules, the variables it asked for, and its startup log.
struct Started {
    modules: Modules,
    asked: Vec<String>,
    log: String,
}

/// Starts a pool of `registry`'s modules from `overlay`, with an environment that holds every
/// variable in `env` and records each one asked for.
fn start(
    pool: &str,
    registry: &Registry,
    overlay: &Overlay,
    env: &BTreeMap<&str, &str>,
) -> Started {
    let asked = Mutex::new(Vec::new());
    let lookup = |name: &str| {
        asked.lock().expect("lock").push(name.to_owned());
        env.get(name).map(|v| (*v).to_owned())
    };
    let (modules, log) = ace_testkit::capture_logs(|| registry.start(pool, overlay, &lookup));
    let modules = modules.expect("the pool starts");
    println!("{pool}:\n{log}");
    Started {
        modules,
        asked: asked.into_inner().expect("lock"),
        log,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pool_resolves_only_the_secrets_its_modules_declare() {
    let dir = tempfile::tempdir().expect("a directory");
    let token_file = dir.path().join("splunk_default_token");
    std::fs::write(&token_file, "ace-rs-fake-splunk-token\n").expect("writes");
    let overlay = Overlay::from_yaml(&format!(
        "connections:
  default:
    type: splunk
    settings: {{host: splunk.example.com, username: ace-rs}}
    secrets: {{password: splunk_default_password, token: splunk_default_token}}
modules:
  splunk_api:
    instances:
      proxy_domain_lookup:
        connections: {{splunk: default}}
        settings:
          query: index=proxy hostname=\"<O_VALUE>\"
secrets:
  resolver_token: env:ACE_RS_TEST_RESOLVER_TOKEN
  splunk_default_password: env:ACE_RS_TEST_SPLUNK_PASSWORD
  splunk_default_token: file:{}
",
        token_file.display()
    ))
    .expect("the overlay loads");
    let env = BTreeMap::from([
        ("ACE_RS_TEST_RESOLVER_TOKEN", "ace-rs-fake-resolver-token"),
        ("ACE_RS_TEST_SPLUNK_PASSWORD", "ace-rs-fake-splunk-password"),
    ]);

    let resolvers = start(
        "resolvers",
        &Registry::new().lookup::<Resolver>(),
        &overlay,
        &env,
    );
    assert_eq!(resolvers.asked, ["ACE_RS_TEST_RESOLVER_TOKEN"]);
    assert!(
        resolvers
            .log
            .contains(r#"resolved the pool's secrets pool="resolvers" secrets=["resolver_token"]"#),
        "{}",
        resolvers.log
    );
    // nothing about the Splunk pool's secrets or section, not even a warning
    assert!(!resolvers.log.contains("splunk"), "{}", resolvers.log);

    let splunk = start(
        "splunk",
        &Registry::new().lookup::<SplunkAnalyzer>(),
        &overlay,
        &env,
    );
    // the token comes from its file, which the resolver pool never opened
    assert_eq!(splunk.asked, ["ACE_RS_TEST_SPLUNK_PASSWORD"]);
    assert!(
        splunk.log.contains(
            r#"resolved the pool's secrets pool="splunk" secrets=["splunk_default_password", "splunk_default_token"]"#
        ),
        "{}",
        splunk.log
    );
    assert!(!splunk.log.contains("resolver"), "{}", splunk.log);
    assert!(splunk.modules.lookup("proxy_domain_lookup").is_some());

    // a declared secret with no source is a warning, and the pool still starts
    let bare = start(
        "bare",
        &Registry::new().lookup::<Resolver>(),
        &Overlay::default(),
        &env,
    );
    assert!(bare.asked.is_empty());
    assert!(
        bare.log.contains(r#"secrets=[]"#) && bare.log.contains("WARN"),
        "{}",
        bare.log
    );
    assert!(
        bare.log.contains("secret=\"resolver_token\""),
        "{}",
        bare.log
    );

    // the resolver pool's module runs with the secret its pool resolved
    let core = Core::start(
        vec![RESOLVER_MANIFEST],
        &["example_resolver"],
        Duration::from_secs(30),
    )
    .await;
    let root = root_with_tasks(&core, &["www.example.com".to_owned()], "example_resolver").await;
    let definition = PoolDefinition {
        name: "resolvers".to_owned(),
        modules: Arc::new(resolvers.modules).into(),
        concurrency: 1,
        sandbox: Default::default(),
    };
    let client = LeaseClient::new(&core.url, TOKEN, "pool").expect("a client");
    let pool = AsyncPool::new(client, &definition).lease_wait(Duration::from_secs(1));
    let stop = CancellationToken::new();
    let running = tokio::spawn({
        let stop = stop.clone();
        async move { pool.run(stop).await }
    });
    wait_until_idle(&core, root, Duration::from_secs(30)).await;
    stop.cancel();
    running.await.expect("the pool stops");
    assert_eq!(
        task_of(&core, root, "example_resolver").await,
        ("done".to_owned(), None)
    );
}

/// Fake AWS Secrets Manager endpoint speaking the JSON 1.1 `GetSecretValue` protocol, counting
/// every request by `SecretId` so tests can prove unbound secrets are never requested and cached
/// values make no second call.
struct FakeSecretsManager {
    url: String,
    secrets: Arc<Mutex<BTreeMap<String, FakeSecret>>>,
    calls: Arc<Mutex<Vec<String>>>,
    _task: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
enum FakeSecret {
    String(String),
    Binary,
    AccessDenied,
}

#[derive(Clone)]
struct FakeState {
    secrets: Arc<Mutex<BTreeMap<String, FakeSecret>>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl FakeSecretsManager {
    async fn start(initial: BTreeMap<String, FakeSecret>) -> Self {
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::routing::post;

        let secrets = Arc::new(Mutex::new(initial));
        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let state = FakeState {
            secrets: secrets.clone(),
            calls: calls.clone(),
        };

        let app = axum::Router::new()
            .route(
                "/",
                post(
                    |State(state): State<FakeState>,
                     headers: HeaderMap,
                     body: axum::body::Bytes| async move {
                        let target = headers
                            .get("x-amz-target")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        if target != "secretsmanager.GetSecretValue" {
                            return (
                                StatusCode::BAD_REQUEST,
                                [("content-type", "application/x-amz-json-1.1")],
                                format!(
                                    r#"{{"__type":"UnknownOperationException","message":"unexpected target {target}"}}"#
                                ),
                            )
                                .into_response();
                        }
                        let payload: serde_json::Value =
                            serde_json::from_slice(&body).expect("JSON body");
                        let secret_id = payload["SecretId"]
                            .as_str()
                            .expect("SecretId")
                            .to_owned();
                        state.calls.lock().expect("calls").push(secret_id.clone());
                        let found = state
                            .secrets
                            .lock()
                            .expect("secrets")
                            .get(&secret_id)
                            .cloned();
                        match found {
                            Some(FakeSecret::String(value)) => (
                                StatusCode::OK,
                                [("content-type", "application/x-amz-json-1.1")],
                                serde_json::json!({
                                    "ARN": format!("arn:aws:secretsmanager:us-east-2:000000000000:secret:{secret_id}"),
                                    "Name": secret_id,
                                    "SecretString": value,
                                })
                                .to_string(),
                            )
                                .into_response(),
                            Some(FakeSecret::Binary) => (
                                StatusCode::OK,
                                [("content-type", "application/x-amz-json-1.1")],
                                serde_json::json!({
                                    "ARN": format!("arn:aws:secretsmanager:us-east-2:000000000000:secret:{secret_id}"),
                                    "Name": secret_id,
                                    "SecretBinary": "AQID",
                                })
                                .to_string(),
                            )
                                .into_response(),
                            Some(FakeSecret::AccessDenied) => (
                                StatusCode::BAD_REQUEST,
                                [("content-type", "application/x-amz-json-1.1")],
                                r#"{"__type":"AccessDeniedException","message":"User is not authorized to perform: secretsmanager:GetSecretValue"}"#
                                    .to_owned(),
                            )
                                .into_response(),
                            None => (
                                StatusCode::BAD_REQUEST,
                                [("content-type", "application/x-amz-json-1.1")],
                                r#"{"__type":"ResourceNotFoundException","message":"Secrets Manager can't find the specified secret."}"#
                                    .to_owned(),
                            )
                                .into_response(),
                        }
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binds");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                eprintln!("fake secrets manager stopped: {e}");
            }
        });
        Self {
            url: format!("http://{addr}"),
            secrets,
            calls,
            _task: task,
        }
    }

    fn access(&self) -> ace_store::aws::Access {
        ace_store::aws::Access::from_parts(
            Some("AKIAIOSFODNN7EXAMPLE".to_owned()),
            Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned()),
            Some("us-east-2".to_owned()),
            ("KEY", "SECRET"),
        )
        .expect("static access")
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("calls").clone()
    }
}

/// PLAN.md 8.3: `aws-secret:<name>` resolves only the secrets bound by the running components,
/// never requests unbound secrets, never logs secret values, and reuses the cached value without
/// making a second Secrets Manager call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_secret_resolves_bound_slot_skips_unbound_and_caches() {
    let sm = FakeSecretsManager::start(BTreeMap::from([
        (
            "ace-rs/dev/bound_token".to_owned(),
            FakeSecret::String("super-secret-splunk-token".to_owned()),
        ),
        (
            "ace-rs/dev/unbound_token".to_owned(),
            FakeSecret::String("must-never-be-read".to_owned()),
        ),
        (
            "ace-rs/dev/resolver_token".to_owned(),
            FakeSecret::String("must-never-be-read-either".to_owned()),
        ),
    ]))
    .await;

    let overlay = Overlay::from_yaml(
        "connections:
  bound:
    type: splunk
    settings: {host: splunk.example.com}
    secrets: {token: bound_token}
  unbound:
    type: splunk
    settings: {host: other.example.com}
    secrets: {token: unbound_token}
modules:
  splunk_api:
    instances:
      proxy_domain_lookup:
        connections: {splunk: bound}
        settings:
          query: index=proxy hostname=\"<O_VALUE>\"
secrets:
  bound_token: aws-secret:ace-rs/dev/bound_token
  bound_alias: aws-secret:ace-rs/dev/bound_token
  unbound_token: aws-secret:ace-rs/dev/unbound_token
  resolver_token: aws-secret:ace-rs/dev/resolver_token
",
    )
    .expect("overlay loads");

    let registry = Registry::new().lookup::<SplunkAnalyzer>();
    let manifests = registry.manifests();
    let components = overlay
        .for_pool(&manifests)
        .components(&manifests)
        .expect("components");
    let cache = ace_pool::secrets::SecretsCache::with_config(Some(sm.url.clone()), sm.access());

    let (first, log) = ace_testkit::capture_logs(|| {
        ace_pool::secrets::resolve_components_with(
            "splunk",
            &components,
            &overlay,
            &|_| None,
            &cache,
        )
    });
    assert_eq!(
        first.get("bound_token").map(|s| s.expose()),
        Some("super-secret-splunk-token")
    );
    assert!(first.get("unbound_token").is_none());
    assert!(first.get("resolver_token").is_none());
    assert_eq!(sm.calls(), ["ace-rs/dev/bound_token"]);
    assert!(
        log.contains(r#"secrets=["bound_token"]"#),
        "expected bound_token in log: {log}"
    );
    assert!(
        !log.contains("super-secret-splunk-token"),
        "secret value leaked into log: {log}"
    );

    // Second resolution in the same process reuses the cache with zero additional API calls,
    // including under another logical secret name pointing at the same AWS secret.
    let second = ace_pool::secrets::resolve_names_with(
        "splunk",
        &["bound_token", "bound_alias"],
        &overlay,
        &|_| None,
        &cache,
    );
    assert_eq!(
        second.get("bound_token").map(|s| s.expose()),
        Some("super-secret-splunk-token")
    );
    assert_eq!(
        second.get("bound_alias").map(|s| s.expose()),
        Some("super-secret-splunk-token")
    );
    assert_eq!(
        sm.calls(),
        ["ace-rs/dev/bound_token"],
        "cached secret must not trigger a second Secrets Manager call"
    );
}

/// PLAN.md 8.3 failure paths: missing secrets, AccessDenied, binary secrets, disabled cache (for
/// contained task processes) and incomplete static credentials warn with the error reason, leave
/// the secret unset, and do not poison the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_secret_failure_paths_warn_and_are_not_cached() {
    let sm = FakeSecretsManager::start(BTreeMap::from([
        ("ace-rs/dev/denied".to_owned(), FakeSecret::AccessDenied),
        ("ace-rs/dev/binary".to_owned(), FakeSecret::Binary),
    ]))
    .await;

    let overlay = Overlay::from_yaml(
        "secrets:
  missing: aws-secret:ace-rs/dev/missing
  denied: aws-secret:ace-rs/dev/denied
  binary: aws-secret:ace-rs/dev/binary
",
    )
    .expect("overlay loads");
    let cache = ace_pool::secrets::SecretsCache::with_config(Some(sm.url.clone()), sm.access());

    let (resolved, log) = ace_testkit::capture_logs(|| {
        ace_pool::secrets::resolve_names_with(
            "lookups",
            &["missing", "denied", "binary"],
            &overlay,
            &|_| None,
            &cache,
        )
    });
    assert!(resolved.names().is_empty());
    assert!(log.contains("ResourceNotFoundException"), "{log}");
    assert!(log.contains("AccessDeniedException"), "{log}");
    assert!(log.contains("secret is binary"), "{log}");

    // Failures are not cached: once the secret exists, a later resolution succeeds.
    sm.secrets.lock().expect("secrets").insert(
        "ace-rs/dev/missing".to_owned(),
        FakeSecret::String("now-available".to_owned()),
    );
    let retried =
        ace_pool::secrets::resolve_names_with("lookups", &["missing"], &overlay, &|_| None, &cache);
    assert_eq!(
        retried.get("missing").map(|s| s.expose()),
        Some("now-available")
    );

    // Disabled cache (used by contained parser task processes) refuses without calling the server.
    let calls_before = sm.calls().len();
    let disabled = ace_pool::secrets::SecretsCache::disabled();
    let (none, disabled_log) = ace_testkit::capture_logs(|| {
        ace_pool::secrets::resolve_names_with(
            "parsers",
            &["missing"],
            &overlay,
            &|_| None,
            &disabled,
        )
    });
    assert!(none.names().is_empty());
    assert!(disabled_log.contains("disabled"), "{disabled_log}");
    assert_eq!(sm.calls().len(), calls_before);

    // FromEnv with one static key missing reports the configuration error without calling AWS.
    let from_env = ace_pool::secrets::SecretsCache::new();
    let (bad_env, env_log) = ace_testkit::capture_logs(|| {
        ace_pool::secrets::resolve_names_with(
            "lookups",
            &["missing"],
            &overlay,
            &|var| {
                if var == ace_pool::secrets::SECRETS_ACCESS_KEY_VAR {
                    Some("AKIA-only-one-key".to_owned())
                } else {
                    None
                }
            },
            &from_env,
        )
    });
    assert!(bad_env.names().is_empty());
    assert!(
        env_log.contains(ace_pool::secrets::SECRETS_SECRET_KEY_VAR),
        "{env_log}"
    );
}

/// Live smoke test against AWS Emulator when `ACE_RS_TEST_SECRETS_ENDPOINT` is set (for example
/// `https://127.0.0.1:9297` with `SSL_CERT_FILE` pointing at the emulator's `ca.pem` and
/// `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE` set). Skipped otherwise so offline `make test`
/// needs no emulator running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_secret_resolves_against_live_emulator_when_configured() {
    let Ok(endpoint) = std::env::var("ACE_RS_TEST_SECRETS_ENDPOINT") else {
        return;
    };
    if endpoint.is_empty() {
        return;
    }

    let access = ace_store::aws::Access::default();
    let sdk_config = access.sdk_config().await;
    let client = aws_sdk_secretsmanager::Client::from_conf(
        aws_sdk_secretsmanager::config::Builder::from(&sdk_config)
            .endpoint_url(&endpoint)
            .build(),
    );
    let secret_name = format!("ace-rs/test/emulated-{}", uuid::Uuid::new_v4());
    client
        .create_secret()
        .name(&secret_name)
        .secret_string("emulated-secret-value")
        .send()
        .await
        .expect("creates secret in AWS Emulator");

    let overlay = Overlay::from_yaml(&format!(
        "secrets:\n  emulated: aws-secret:{secret_name}\n  absent: aws-secret:ace-rs/test/does-not-exist\n"
    ))
    .expect("overlay loads");
    let cache = ace_pool::secrets::SecretsCache::with_config(Some(endpoint), access);

    let (resolved, log) = ace_testkit::capture_logs(|| {
        ace_pool::secrets::resolve_names_with(
            "emulator",
            &["emulated", "absent"],
            &overlay,
            &ace_pool::secrets::process_env,
            &cache,
        )
    });
    assert_eq!(
        resolved.get("emulated").map(|s| s.expose()),
        Some("emulated-secret-value")
    );
    assert!(resolved.get("absent").is_none());
    assert!(log.contains("ResourceNotFoundException"), "{log}");

    // Delete the secret from the emulator and verify the second lookup still serves the cached value.
    client
        .delete_secret()
        .secret_id(&secret_name)
        .force_delete_without_recovery(true)
        .send()
        .await
        .expect("deletes secret");
    let cached = ace_pool::secrets::resolve_names_with(
        "emulator",
        &["emulated"],
        &overlay,
        &ace_pool::secrets::process_env,
        &cache,
    );
    assert_eq!(
        cached.get("emulated").map(|s| s.expose()),
        Some("emulated-secret-value")
    );
}
