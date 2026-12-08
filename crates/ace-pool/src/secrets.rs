//! A pool's secrets (PLAN.md 2.24, 8.3): a process resolves the secrets its own modules' manifests
//! and bound connections declare and no others, wherever the site overlay says each one comes from
//! (`env:`, `file:` or `aws-secret:`). ace3 resolved every `env:` reference in its whole
//! configuration in every process (#1009), so a container needed the variables of services it never
//! ran.
//!
//! A declared secret that isn't set is a warning, not a failed startup: a module may need only
//! one of the secrets it declares, as the Splunk module needs a password or a token, and a task
//! that needs a missing one fails with `MissingSecret`.
//!
//! `aws-secret:<name>` values are fetched from AWS Secrets Manager at start and cached in the
//! process (`SecretsCache`), so resolving the same secret across modules, handlers or settings
//! reloads makes one `GetSecretValue` call. Uncached fetches run on a short-lived helper thread
//! with a single-threaded Tokio runtime that exits before returning, so callers work identically
//! whether they run before containment (`lookup_main`) or inside an existing Tokio runtime
//! (`hunter`, `collector`, tests).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ace_sdk::{Manifest, Overlay, Secret, SecretSource, Secrets};
use ace_store::aws::Access;
use aws_sdk_secretsmanager::error::DisplayErrorContext;

/// Optional endpoint URL override for AWS Secrets Manager (for local AWS Emulator or tests).
pub const SECRETS_ENDPOINT_VAR: &str = "ACE_RS_SECRETS_ENDPOINT";

/// Optional AWS region override for AWS Secrets Manager; falls back to the AWS region chain.
pub const SECRETS_REGION_VAR: &str = "ACE_RS_SECRETS_REGION";

/// Optional static access key for AWS Secrets Manager (dev/emulator); without both keys, uses the
/// AWS credential chain.
pub const SECRETS_ACCESS_KEY_VAR: &str = "ACE_RS_SECRETS_ACCESS_KEY";

/// Optional static secret key paired with [`SECRETS_ACCESS_KEY_VAR`].
pub const SECRETS_SECRET_KEY_VAR: &str = "ACE_RS_SECRETS_SECRET_KEY";

/// Bound on one Secrets Manager `GetSecretValue` request so startup never hangs on an unreachable
/// endpoint.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Bound on shutting down the helper Tokio runtime after fetching uncached secrets.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// In-process cache and backend configuration for `aws-secret:<name>` overlay sources.
#[derive(Debug)]
pub struct SecretsCache {
    mode: AwsMode,
    values: Mutex<HashMap<String, Secret>>,
}

#[derive(Debug)]
enum AwsMode {
    /// Reads optional endpoint/region/static keys from the caller's environment function and falls
    /// back to the AWS credential and region chains.
    FromEnv,
    /// Uses an explicit endpoint and AWS access configuration (for isolated tests).
    Explicit {
        endpoint: Option<String>,
        access: Access,
    },
    /// Refuses `aws-secret:` sources without touching the network (for contained task processes).
    Disabled,
}

impl Default for SecretsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretsCache {
    /// A cache that configures AWS Secrets Manager from `ACE_RS_SECRETS_*` and the AWS SDK chains.
    pub fn new() -> Self {
        Self {
            mode: AwsMode::FromEnv,
            values: Mutex::new(HashMap::new()),
        }
    }

    /// A cache pinned to an explicit endpoint and AWS [`Access`] configuration (for tests).
    pub fn with_config(endpoint: Option<String>, access: Access) -> Self {
        Self {
            mode: AwsMode::Explicit { endpoint, access },
            values: Mutex::new(HashMap::new()),
        }
    }

    /// A cache that refuses any `aws-secret:` source without starting a thread or touching the
    /// network, for contained parser task processes that hold no network route.
    pub fn disabled() -> Self {
        Self {
            mode: AwsMode::Disabled,
            values: Mutex::new(HashMap::new()),
        }
    }

    /// Resolves one [`SecretSource`] (`env:`, `file:`, or `aws-secret:`), using this cache for
    /// `aws-secret:` so repeated lookups in the same process make no second Secrets Manager call.
    pub fn resolve_source(
        &self,
        source: &SecretSource,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Secret, String> {
        match source {
            SecretSource::Env(variable) => env(variable)
                .map(Secret::new)
                .ok_or_else(|| format!("{source}: not set")),
            SecretSource::File(path) => std::fs::read_to_string(path)
                .map(|text| {
                    let text = text.strip_suffix('\n').unwrap_or(&text);
                    let text = text.strip_suffix('\r').unwrap_or(text).to_owned();
                    Secret::new(text)
                })
                .map_err(|e| format!("{source}: {e}")),
            SecretSource::AwsSecret(id) => {
                if let Some(secret) = self.get_cached(id) {
                    return Ok(secret);
                }
                let ids = BTreeSet::from([id.as_str()]);
                let mut fetched = self.fetch_batch(&ids, env);
                match fetched.remove(id.as_str()) {
                    Some(Ok(secret)) => Ok(secret),
                    Some(Err(e)) => Err(format!("{source}: {e}")),
                    None => Err(format!("{source}: no response from Secrets Manager")),
                }
            }
        }
    }

    fn get_cached(&self, secret_id: &str) -> Option<Secret> {
        self.values
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(secret_id)
            .cloned()
    }

    fn insert_cached(&self, secret_id: String, value: Secret) {
        self.values
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(secret_id, value);
    }

    fn fetch_batch(
        &self,
        ids: &BTreeSet<&str>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> HashMap<String, Result<Secret, String>> {
        let (endpoint, access) = match &self.mode {
            AwsMode::Disabled => {
                return ids
                    .iter()
                    .map(|id| {
                        (
                            (*id).to_owned(),
                            Err("AWS Secrets Manager is disabled in this process".to_owned()),
                        )
                    })
                    .collect();
            }
            AwsMode::Explicit { endpoint, access } => (endpoint.clone(), access.clone()),
            AwsMode::FromEnv => {
                let endpoint = env(SECRETS_ENDPOINT_VAR)
                    .filter(|v| !v.is_empty())
                    .or_else(|| env("AWS_ENDPOINT_URL").filter(|v| !v.is_empty()));
                let access = match Access::from_parts(
                    env(SECRETS_ACCESS_KEY_VAR),
                    env(SECRETS_SECRET_KEY_VAR),
                    env(SECRETS_REGION_VAR),
                    (SECRETS_ACCESS_KEY_VAR, SECRETS_SECRET_KEY_VAR),
                ) {
                    Ok(access) => access,
                    Err(e) => {
                        let msg = e.to_string();
                        return ids
                            .iter()
                            .map(|id| ((*id).to_owned(), Err(msg.clone())))
                            .collect();
                    }
                };
                (endpoint, access)
            }
        };

        let owned_ids: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
        // Run on a dedicated helper thread with a current_thread runtime that exits before join:
        // works both inside an existing Tokio runtime (hunter, collector, async tests) and before
        // Landlock/seccomp containment (lookup_main, which requires a single-threaded process).
        let handle = std::thread::Builder::new()
            .name("ace-rs-aws-secrets".to_owned())
            .spawn(move || fetch_on_isolated_runtime(endpoint, access, owned_ids));
        let results = match handle {
            // Bounded: every operation inside `fetch_on_isolated_runtime` (SDK config and each
            // `GetSecretValue`) has a `FETCH_TIMEOUT` and the runtime exits within
            // `RUNTIME_SHUTDOWN_TIMEOUT`.
            Ok(handle) => match handle.join() {
                Ok(results) => results,
                Err(_) => ids
                    .iter()
                    .map(|id| {
                        (
                            (*id).to_owned(),
                            Err("the Secrets Manager helper thread panicked".to_owned()),
                        )
                    })
                    .collect(),
            },
            Err(e) => {
                let msg = format!("starting Secrets Manager helper thread: {e}");
                ids.iter()
                    .map(|id| ((*id).to_owned(), Err(msg.clone())))
                    .collect()
            }
        };

        for (id, result) in &results {
            if let Ok(secret) = result {
                self.insert_cached(id.clone(), secret.clone());
            }
        }
        results
    }
}

fn process_cache() -> &'static SecretsCache {
    static CACHE: OnceLock<SecretsCache> = OnceLock::new();
    CACHE.get_or_init(SecretsCache::new)
}

fn fetch_on_isolated_runtime(
    endpoint: Option<String>,
    access: Access,
    ids: Vec<String>,
) -> HashMap<String, Result<Secret, String>> {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let msg = format!("building runtime for Secrets Manager: {e}");
            return ids.into_iter().map(|id| (id, Err(msg.clone()))).collect();
        }
    };
    let results = runtime.block_on(async move {
        let sdk_config = match tokio::time::timeout(FETCH_TIMEOUT, access.sdk_config()).await {
            Ok(config) => config,
            Err(_) => {
                let msg = format!(
                    "timed out after {}s loading AWS config for Secrets Manager",
                    FETCH_TIMEOUT.as_secs()
                );
                return ids.into_iter().map(|id| (id, Err(msg.clone()))).collect();
            }
        };
        let mut builder = aws_sdk_secretsmanager::config::Builder::from(&sdk_config);
        if let Some(url) = endpoint {
            builder = builder.endpoint_url(url);
        }
        let client = aws_sdk_secretsmanager::Client::from_conf(builder.build());
        let mut out = HashMap::with_capacity(ids.len());
        for id in ids {
            let fetched = match tokio::time::timeout(
                FETCH_TIMEOUT,
                client.get_secret_value().secret_id(&id).send(),
            )
            .await
            {
                Ok(Ok(response)) => {
                    if let Some(text) = response.secret_string() {
                        Ok(Secret::new(text.to_owned()))
                    } else if response.secret_binary().is_some() {
                        Err("secret is binary, expected a UTF-8 string".to_owned())
                    } else {
                        Err("Secrets Manager returned no secret value".to_owned())
                    }
                }
                Ok(Err(err)) => Err(DisplayErrorContext(&err).to_string()),
                Err(_) => Err(format!(
                    "timed out after {}s waiting for Secrets Manager",
                    FETCH_TIMEOUT.as_secs()
                )),
            };
            out.insert(id, fetched);
        }
        out
    });
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    results
}

/// Resolves one [`SecretSource`] using the process-wide [`SecretsCache`].
pub fn resolve_source(
    source: &SecretSource,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Secret, String> {
    process_cache().resolve_source(source, env)
}

/// Resolves the secrets `manifests` declare from the overlay's sources, reading environment
/// variables through `env`, and logs which it resolved. Nothing else in the overlay is read.
pub fn resolve(
    pool: &str,
    manifests: &[Manifest],
    overlay: &Overlay,
    env: &dyn Fn(&str) -> Option<String>,
) -> Secrets {
    resolve_with(pool, manifests, overlay, env, process_cache())
}

/// As [`resolve`], using `cache` for `aws-secret:` sources.
pub fn resolve_with(
    pool: &str,
    manifests: &[Manifest],
    overlay: &Overlay,
    env: &dyn Fn(&str) -> Option<String>,
    cache: &SecretsCache,
) -> Secrets {
    let declared: Vec<&str> = manifests
        .iter()
        .flat_map(|m| m.secrets.iter().copied())
        .collect();
    resolve_names_with(pool, &declared, overlay, env, cache)
}

/// Resolves the secrets `components` need: their modules' declared ones and the ones their shared
/// connections name (`ace_sdk::connections`), and no others, as `resolve` does for manifests. A
/// connection no component of the process binds has none of its secrets resolved here.
pub fn resolve_components(
    pool: &str,
    components: &[ace_sdk::Component],
    overlay: &Overlay,
    env: &dyn Fn(&str) -> Option<String>,
) -> Secrets {
    resolve_components_with(pool, components, overlay, env, process_cache())
}

/// As [`resolve_components`], using `cache` for `aws-secret:` sources.
pub fn resolve_components_with(
    pool: &str,
    components: &[ace_sdk::Component],
    overlay: &Overlay,
    env: &dyn Fn(&str) -> Option<String>,
    cache: &SecretsCache,
) -> Secrets {
    let bindings: Vec<ace_sdk::Binding> = components
        .iter()
        .flat_map(|c| c.connections.iter().cloned())
        .collect();
    let declared: Vec<&str> = components
        .iter()
        .flat_map(|c| c.manifest.secrets.iter().copied())
        .chain(ace_sdk::connections::secret_names(&bindings))
        .collect();
    resolve_names_with(pool, &declared, overlay, env, cache)
}

/// Resolves the secrets named in `declared`, as `resolve` does for a pool's manifests. A process
/// that isn't a pool, such as the hunter (PLAN.md 6.4), declares its own and is held to them the
/// same way.
pub fn resolve_names(
    pool: &str,
    declared: &[&str],
    overlay: &Overlay,
    env: &dyn Fn(&str) -> Option<String>,
) -> Secrets {
    resolve_names_with(pool, declared, overlay, env, process_cache())
}

/// As [`resolve_names`], using `cache` for `aws-secret:` sources.
pub fn resolve_names_with(
    pool: &str,
    declared: &[&str],
    overlay: &Overlay,
    env: &dyn Fn(&str) -> Option<String>,
    cache: &SecretsCache,
) -> Secrets {
    let declared: BTreeSet<&str> = declared.iter().copied().collect();
    let mut secrets = Secrets::new();
    let mut unset: BTreeMap<&str, String> = BTreeMap::new();
    let mut pending_aws: Vec<(&str, &str)> = Vec::new();
    for name in declared {
        let Some(source) = overlay.secrets.get(name) else {
            unset.insert(name, "the overlay names no source".to_owned());
            continue;
        };
        match source {
            SecretSource::Env(variable) => match env(variable) {
                Some(value) => secrets = secrets.with(name, Secret::new(value)),
                None => {
                    unset.insert(name, format!("{source}: not set"));
                }
            },
            SecretSource::File(path) => match std::fs::read_to_string(path) {
                Ok(text) => {
                    let text = text.strip_suffix('\n').unwrap_or(&text);
                    let text = text.strip_suffix('\r').unwrap_or(text).to_owned();
                    secrets = secrets.with(name, Secret::new(text));
                }
                Err(e) => {
                    unset.insert(name, format!("{source}: {e}"));
                }
            },
            SecretSource::AwsSecret(secret_id) => {
                if let Some(cached) = cache.get_cached(secret_id) {
                    secrets = secrets.with(name, cached);
                } else {
                    pending_aws.push((name, secret_id.as_str()));
                }
            }
        }
    }
    if !pending_aws.is_empty() {
        let unique_ids: BTreeSet<&str> = pending_aws.iter().map(|(_, id)| *id).collect();
        let fetched = cache.fetch_batch(&unique_ids, env);
        for (name, secret_id) in pending_aws {
            match fetched.get(secret_id) {
                Some(Ok(value)) => secrets = secrets.with(name, value.clone()),
                Some(Err(why)) => {
                    unset.insert(name, format!("aws-secret:{secret_id}: {why}"));
                }
                None => {
                    unset.insert(
                        name,
                        format!("aws-secret:{secret_id}: missing from fetch batch"),
                    );
                }
            }
        }
    }
    tracing::info!(pool, secrets = ?secrets.names(), "resolved the pool's secrets");
    for (name, why) in unset {
        tracing::warn!(pool, secret = name, "a declared secret isn't set: {why}");
    }
    secrets
}

/// The process's own environment, for `resolve`.
pub fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}
