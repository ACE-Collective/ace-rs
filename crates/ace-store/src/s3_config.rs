//! Versioned S3 configuration and signatures loading (PLAN.md 8.4, 0007 *Data*).
//!
//! On AWS, the site overlay, observable types file, module `settings_file`s, modifier rules and
//! signatures data live in a versioned S3 location (`s3://<bucket>/<key>` or
//! `s3://<bucket>/<prefix>`). Each component reads them at cold start, and long-running components
//! poll about once a minute for a new `VersionId` or `ETag` (PLAN.md decisions 65 and 66).
//!
//! All S3 calls reuse [`crate::aws::Access`] and bound connect and operation times. Synchronous
//! callers (`Overlay::read`, `types_file::start`) run on a short-lived helper thread whose
//! single-threaded Tokio runtime shuts down before returning, so they work both before
//! Landlock/seccomp containment and inside an existing Tokio runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{BehaviorVersion, RequestChecksumCalculation, ResponseChecksumValidation};
use aws_sdk_s3::error::DisplayErrorContext;
use tokio::io::AsyncWriteExt;

use crate::CONNECT_TIMEOUT;
use crate::aws::Access;

/// Optional endpoint URL override for S3 config reads (falls back to `AWS_ENDPOINT_URL`).
pub const CONFIG_ENDPOINT_VAR: &str = "ACE_RS_CONFIG_ENDPOINT";
/// Optional AWS region override for S3 config reads; falls back to the AWS region chain.
pub const CONFIG_REGION_VAR: &str = "ACE_RS_CONFIG_REGION";
/// Optional static access key for S3 config reads (dev/emulator); without both keys, uses the AWS
/// credential chain.
pub const CONFIG_ACCESS_KEY_VAR: &str = "ACE_RS_CONFIG_ACCESS_KEY";
/// Optional static secret key paired with [`CONFIG_ACCESS_KEY_VAR`].
pub const CONFIG_SECRET_KEY_VAR: &str = "ACE_RS_CONFIG_SECRET_KEY";
/// Optional boolean (`true`/`false`) to force path-style S3 addressing; defaults to `true` when an
/// explicit endpoint URL is set and `false` against real AWS S3.
pub const CONFIG_PATH_STYLE_VAR: &str = "ACE_RS_CONFIG_PATH_STYLE";

/// Bound on one S3 config metadata or object request.
pub const CONFIG_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// Bound on shutting down a temporary helper runtime.
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Returns whether `value` is an S3 URI (`s3://...`).
pub fn is_s3_uri(value: &str) -> bool {
    value.starts_with("s3://")
}

/// A parsed `s3://<bucket>/<key>` URI.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct S3Uri {
    pub bucket: String,
    pub key: String,
}

impl S3Uri {
    /// Parses an object URI (`s3://<bucket>/<key>`), refusing an empty bucket or empty key.
    pub fn parse_object(uri: &str) -> Result<Self, S3ConfigError> {
        let parsed = Self::parse_prefix(uri)?;
        if parsed.key.is_empty() {
            return Err(S3ConfigError::InvalidUri {
                uri: uri.to_owned(),
                reason: "missing object key".to_owned(),
            });
        }
        Ok(parsed)
    }

    /// Parses a prefix URI (`s3://<bucket>` or `s3://<bucket>/<prefix>`), refusing an empty
    /// bucket. Leading `/` on the key is stripped.
    pub fn parse_prefix(uri: &str) -> Result<Self, S3ConfigError> {
        let rest = uri
            .strip_prefix("s3://")
            .ok_or_else(|| S3ConfigError::InvalidUri {
                uri: uri.to_owned(),
                reason: "must start with s3://".to_owned(),
            })?;
        let (bucket, key) = match rest.split_once('/') {
            Some((bucket, key)) => (bucket, key.trim_start_matches('/')),
            None => (rest, ""),
        };
        if bucket.is_empty()
            || bucket.contains(char::is_whitespace)
            || bucket.contains('\0')
            || key.contains('\0')
        {
            return Err(S3ConfigError::InvalidUri {
                uri: uri.to_owned(),
                reason: "invalid bucket or key".to_owned(),
            });
        }
        Ok(Self {
            bucket: bucket.to_owned(),
            key: key.to_owned(),
        })
    }

    /// Normalized prefix ending with `/` when non-empty, for `ListObjectsV2`.
    pub fn list_prefix(&self) -> String {
        if self.key.is_empty() {
            String::new()
        } else if self.key.ends_with('/') {
            self.key.clone()
        } else {
            format!("{}/", self.key)
        }
    }
}

impl std::fmt::Display for S3Uri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.key.is_empty() {
            write!(f, "s3://{}", self.bucket)
        } else {
            write!(f, "s3://{}/{}", self.bucket, self.key)
        }
    }
}

/// Version metadata S3 returns for an object (`VersionId` on versioned buckets and `ETag`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectVersion {
    pub etag: Option<String>,
    pub version_id: Option<String>,
}

/// An object read from S3 with its version metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedObject {
    pub bytes: Vec<u8>,
    pub version: ObjectVersion,
}

/// Bounds on [`S3ConfigClient::sync_prefix`] so a misconfigured prefix cannot fill local disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncLimits {
    pub max_objects: usize,
    pub max_object_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for SyncLimits {
    fn default() -> Self {
        Self {
            max_objects: 2_000,
            max_object_bytes: 16 << 20,
            max_total_bytes: 64 << 20,
        }
    }
}

/// What one [`S3ConfigClient::sync_prefix`] pass remembers between polls.
#[derive(Debug, Clone, Default)]
pub struct SyncState {
    entries: BTreeMap<String, ObjectVersion>,
}

impl SyncState {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Counts from one [`S3ConfigClient::sync_prefix`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub downloaded: usize,
    pub removed: usize,
    pub unchanged: usize,
}

/// Connection configuration for [`S3ConfigClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ConfigSettings {
    pub endpoint: Option<String>,
    pub path_style: bool,
    pub access: Access,
}

impl S3ConfigSettings {
    /// Reads optional `ACE_RS_CONFIG_*` variables (falling back to `AWS_ENDPOINT_URL` and the AWS
    /// credential/region chains).
    pub fn from_env() -> Result<Self, S3ConfigError> {
        Self::from_lookup(&|name| std::env::var(name).ok())
    }

    /// Reads configuration through `env`, for tests.
    pub fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Result<Self, S3ConfigError> {
        let non_empty = |name: &str| env(name).filter(|v| !v.trim().is_empty());
        let endpoint = non_empty(CONFIG_ENDPOINT_VAR).or_else(|| non_empty("AWS_ENDPOINT_URL"));
        let path_style = match non_empty(CONFIG_PATH_STYLE_VAR) {
            Some(value) => match value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => {
                    return Err(S3ConfigError::Config(format!(
                        "{CONFIG_PATH_STYLE_VAR} must be true or false (got {value:?})"
                    )));
                }
            },
            None => endpoint.is_some(),
        };
        let access = Access::from_parts(
            env(CONFIG_ACCESS_KEY_VAR),
            env(CONFIG_SECRET_KEY_VAR),
            env(CONFIG_REGION_VAR),
            (CONFIG_ACCESS_KEY_VAR, CONFIG_SECRET_KEY_VAR),
        )
        .map_err(|e| S3ConfigError::Config(e.to_string()))?;
        Ok(Self {
            endpoint,
            path_style,
            access,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum S3ConfigError {
    #[error("invalid S3 URI {uri:?}: {reason}")]
    InvalidUri { uri: String, reason: String },
    #[error("S3 config settings: {0}")]
    Config(String),
    #[error("S3 {operation} of {uri}: {message}")]
    S3 {
        operation: &'static str,
        uri: String,
        summary: String,
        message: String,
    },
    #[error("{uri} is over {limit} bytes")]
    TooLarge { uri: String, limit: u64 },
    #[error("prefix {uri} exceeds sync limit: {reason}")]
    SyncLimit { uri: String, reason: String },
    #[error("unsafe S3 key {key:?}: {reason}")]
    UnsafeKey { key: String, reason: String },
    #[error("local mirror I/O at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("S3 config runtime error: {0}")]
    Runtime(String),
}

impl S3ConfigError {
    /// A stable failure key without per-request IDs or timestamps, so polling loops log an
    /// unchanged error once at ERROR while still recording the full error chain on that first log.
    pub fn stable_reason(&self) -> String {
        match self {
            S3ConfigError::S3 {
                operation,
                uri,
                summary,
                ..
            } => format!("S3 {operation} of {uri}: {summary}"),
            other => other.to_string(),
        }
    }
}

fn s3_error<E, R>(
    operation: &'static str,
    uri: &S3Uri,
    err: &aws_sdk_s3::error::SdkError<E, R>,
) -> S3ConfigError
where
    E: std::error::Error + aws_sdk_s3::error::ProvideErrorMetadata + std::fmt::Debug + 'static,
    R: std::fmt::Debug,
{
    use aws_sdk_s3::error::SdkError;
    let summary = match err {
        SdkError::ServiceError(service) => {
            let meta = service.err().meta();
            match (meta.code(), meta.message()) {
                (Some(code), Some(msg)) => format!("{code}: {msg}"),
                (Some(code), None) => code.to_owned(),
                (None, Some(msg)) => msg.to_owned(),
                (None, None) => service.err().to_string(),
            }
        }
        SdkError::TimeoutError(_) => "request timed out".to_owned(),
        SdkError::DispatchFailure(_) => "network dispatch failure".to_owned(),
        SdkError::ResponseError(_) => "malformed S3 response".to_owned(),
        SdkError::ConstructionFailure(_) => "request construction failure".to_owned(),
        other => other.to_string(),
    };
    S3ConfigError::S3 {
        operation,
        uri: uri.to_string(),
        summary,
        message: DisplayErrorContext(err).to_string(),
    }
}

/// Client for reading configuration objects and syncing configuration/signatures prefixes from S3.
#[derive(Debug, Clone)]
pub struct S3ConfigClient {
    s3: aws_sdk_s3::Client,
}

impl S3ConfigClient {
    /// Builds a client from [`S3ConfigSettings`], bounding every connect and operation call.
    pub async fn new(settings: &S3ConfigSettings) -> Result<Self, S3ConfigError> {
        let region = tokio::time::timeout(CONFIG_OPERATION_TIMEOUT, settings.access.region())
            .await
            .map_err(|_| {
                S3ConfigError::Config(format!(
                    "timed out after {}s resolving AWS region",
                    CONFIG_OPERATION_TIMEOUT.as_secs()
                ))
            })?;
        let mut builder = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .credentials_provider(settings.access.credentials(Some(region.clone())))
            .region(region)
            .force_path_style(settings.path_style)
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(CONNECT_TIMEOUT)
                    .operation_timeout(CONFIG_OPERATION_TIMEOUT)
                    .build(),
            );
        if let Some(endpoint) = &settings.endpoint {
            builder = builder.endpoint_url(endpoint);
        }
        Ok(Self {
            s3: aws_sdk_s3::Client::from_conf(builder.build()),
        })
    }

    /// Reads `uri` from S3, enforcing `max_bytes` while streaming the response body.
    pub async fn fetch_object(
        &self,
        uri: &S3Uri,
        max_bytes: u64,
    ) -> Result<FetchedObject, S3ConfigError> {
        let mut resp = self
            .s3
            .get_object()
            .bucket(&uri.bucket)
            .key(&uri.key)
            .send()
            .await
            .map_err(|e| s3_error("GetObject", uri, &e))?;
        if let Some(len) = resp.content_length()
            && len as u64 > max_bytes
        {
            return Err(S3ConfigError::TooLarge {
                uri: uri.to_string(),
                limit: max_bytes,
            });
        }
        let version = ObjectVersion {
            etag: resp.e_tag().map(str::to_owned),
            version_id: resp.version_id().map(str::to_owned),
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.body.try_next().await.map_err(|e| S3ConfigError::S3 {
            operation: "GetObject body",
            uri: uri.to_string(),
            summary: "reading response body failed".to_owned(),
            message: e.to_string(),
        })? {
            if bytes.len() as u64 + chunk.len() as u64 > max_bytes {
                return Err(S3ConfigError::TooLarge {
                    uri: uri.to_string(),
                    limit: max_bytes,
                });
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(FetchedObject { bytes, version })
    }

    /// Checks whether `uri` changed from `seen` (`HeadObject` comparing `version_id` and `etag`)
    /// and fetches its bytes only when changed or when `seen` is `None`.
    pub async fn fetch_if_changed(
        &self,
        uri: &S3Uri,
        seen: Option<&ObjectVersion>,
        max_bytes: u64,
    ) -> Result<Option<FetchedObject>, S3ConfigError> {
        if let Some(seen) = seen {
            let head = self
                .s3
                .head_object()
                .bucket(&uri.bucket)
                .key(&uri.key)
                .send()
                .await
                .map_err(|e| s3_error("HeadObject", uri, &e))?;
            let current = ObjectVersion {
                etag: head.e_tag().map(str::to_owned),
                version_id: head.version_id().map(str::to_owned),
            };
            if current == *seen && (current.version_id.is_some() || current.etag.is_some()) {
                return Ok(None);
            }
        }
        self.fetch_object(uri, max_bytes).await.map(Some)
    }

    /// Syncs all objects under `prefix` into `dest`, writing changed files atomically and removing
    /// local files that disappeared from S3.
    pub async fn sync_prefix(
        &self,
        prefix: &S3Uri,
        dest: &Path,
        state: &mut SyncState,
        limits: SyncLimits,
    ) -> Result<SyncReport, S3ConfigError> {
        tokio::fs::create_dir_all(dest)
            .await
            .map_err(|source| S3ConfigError::Io {
                path: dest.display().to_string(),
                source,
            })?;
        let list_prefix = prefix.list_prefix();
        let mut remote: BTreeMap<String, (String, Option<String>, u64)> = BTreeMap::new();
        let mut continuation: Option<String> = None;
        let mut total_bytes: u64 = 0;

        loop {
            let mut req = self
                .s3
                .list_objects_v2()
                .bucket(&prefix.bucket)
                .prefix(&list_prefix);
            if let Some(token) = continuation.take() {
                req = req.continuation_token(token);
            }
            let page = req
                .send()
                .await
                .map_err(|e| s3_error("ListObjectsV2", prefix, &e))?;
            for obj in page.contents() {
                let Some(full_key) = obj.key() else {
                    continue;
                };
                // Skip S3 directory marker objects.
                if full_key.ends_with('/') {
                    continue;
                }
                let rel = full_key.strip_prefix(&list_prefix).unwrap_or(full_key);
                validate_rel_path(rel)?;
                let size = obj.size().unwrap_or(0).max(0) as u64;
                if size > limits.max_object_bytes {
                    return Err(S3ConfigError::TooLarge {
                        uri: format!("s3://{}/{full_key}", prefix.bucket),
                        limit: limits.max_object_bytes,
                    });
                }
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > limits.max_total_bytes {
                    return Err(S3ConfigError::SyncLimit {
                        uri: prefix.to_string(),
                        reason: format!("total bytes exceed {}", limits.max_total_bytes),
                    });
                }
                if remote.len() >= limits.max_objects {
                    return Err(S3ConfigError::SyncLimit {
                        uri: prefix.to_string(),
                        reason: format!("object count exceeds {}", limits.max_objects),
                    });
                }
                remote.insert(
                    rel.to_owned(),
                    (full_key.to_owned(), obj.e_tag().map(str::to_owned), size),
                );
            }
            if page.is_truncated().unwrap_or(false) {
                continuation = page.next_continuation_token().map(str::to_owned);
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }

        let mut report = SyncReport::default();
        let mut next_entries = BTreeMap::new();
        for (rel, (full_key, list_etag, _)) in &remote {
            let local_path = dest.join(rel);
            let unchanged = state
                .entries
                .get(rel)
                .is_some_and(|prev| prev.etag.is_some() && prev.etag == *list_etag)
                && tokio::fs::try_exists(&local_path).await.unwrap_or(false);
            if unchanged {
                report.unchanged += 1;
                if let Some(prev) = state.entries.get(rel) {
                    next_entries.insert(rel.clone(), prev.clone());
                }
                continue;
            }
            let obj_uri = S3Uri {
                bucket: prefix.bucket.clone(),
                key: full_key.clone(),
            };
            let fetched = self.fetch_object(&obj_uri, limits.max_object_bytes).await?;
            write_atomic(&local_path, &fetched.bytes).await?;
            report.downloaded += 1;
            next_entries.insert(rel.clone(), fetched.version);
        }

        // Remove local files that disappeared from S3.
        let remote_keys: BTreeSet<&String> = remote.keys().collect();
        for old_rel in state.entries.keys() {
            if !remote_keys.contains(old_rel) {
                let local_path = dest.join(old_rel);
                if let Err(e) = tokio::fs::remove_file(&local_path).await
                    && e.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(S3ConfigError::Io {
                        path: local_path.display().to_string(),
                        source: e,
                    });
                }
                prune_empty_parents(&local_path, dest).await;
                report.removed += 1;
            }
        }
        state.entries = next_entries;
        Ok(report)
    }
}

/// Writes `bytes` to a sibling temp file and renames it onto `dest`, so concurrent readers never
/// see a half-written config file.
pub async fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<(), S3ConfigError> {
    let parent = dest.parent().ok_or_else(|| S3ConfigError::Io {
        path: dest.display().to_string(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
    })?;
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|source| S3ConfigError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = parent.join(format!(".{name}.{}.{nonce}.tmp", std::process::id()));
    let write_res = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        file.write_all(bytes).await?;
        file.sync_data().await?;
        drop(file);
        tokio::fs::rename(&tmp, dest).await
    }
    .await;
    if let Err(source) = write_res {
        if let Err(rm) = tokio::fs::remove_file(&tmp).await
            && rm.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(path = %tmp.display(), "removing temp mirror file failed: {rm}");
        }
        return Err(S3ConfigError::Io {
            path: dest.display().to_string(),
            source,
        });
    }
    Ok(())
}

async fn prune_empty_parents(file: &Path, root: &Path) {
    let mut cur = file.parent();
    while let Some(dir) = cur {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if tokio::fs::remove_dir(dir).await.is_err() {
            break;
        }
        cur = dir.parent();
    }
}

/// Validates a relative path derived from an S3 key so syncing can never escape `dest`.
fn validate_rel_path(rel: &str) -> Result<(), S3ConfigError> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return Err(S3ConfigError::UnsafeKey {
            key: rel.to_owned(),
            reason: "empty or contains forbidden character".to_owned(),
        });
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(S3ConfigError::UnsafeKey {
            key: rel.to_owned(),
            reason: "must be relative".to_owned(),
        });
    }
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(S3ConfigError::UnsafeKey {
                key: rel.to_owned(),
                reason: "contains parent or root component".to_owned(),
            });
        }
    }
    Ok(())
}

/// Runs an async S3 config operation on a short-lived helper thread with a single-threaded Tokio
/// runtime that shuts down before returning, so synchronous callers work both inside an existing
/// Tokio runtime and before Landlock/seccomp containment.
fn run_isolated<T, F, Fut>(op: F) -> Result<T, S3ConfigError>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, S3ConfigError>>,
{
    let handle = std::thread::Builder::new()
        .name("ace-rs-s3-config".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| S3ConfigError::Runtime(format!("building runtime: {e}")))?;
            let result = runtime.block_on(op());
            runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
            result
        })
        .map_err(|e| S3ConfigError::Runtime(format!("spawning helper thread: {e}")))?;
    // Bounded: every S3 operation inside `op` uses `CONFIG_OPERATION_TIMEOUT` (30 s) and the
    // helper runtime exits within `RUNTIME_SHUTDOWN_TIMEOUT` (2 s).
    let joined = handle.join();
    joined.map_err(|_| S3ConfigError::Runtime("helper thread panicked".to_owned()))?
}

/// Blocking wrapper around [`S3ConfigClient::fetch_object`] for synchronous startup paths.
pub fn fetch_object_blocking(
    settings: S3ConfigSettings,
    uri: S3Uri,
    max_bytes: u64,
) -> Result<FetchedObject, S3ConfigError> {
    run_isolated(move || async move {
        let client = S3ConfigClient::new(&settings).await?;
        client.fetch_object(&uri, max_bytes).await
    })
}

/// Blocking wrapper around [`S3ConfigClient::fetch_if_changed`] for synchronous polling threads
/// such as `types_file::watch`.
pub fn fetch_if_changed_blocking(
    settings: S3ConfigSettings,
    uri: S3Uri,
    seen: Option<ObjectVersion>,
    max_bytes: u64,
) -> Result<Option<FetchedObject>, S3ConfigError> {
    run_isolated(move || async move {
        let client = S3ConfigClient::new(&settings).await?;
        client
            .fetch_if_changed(&uri, seen.as_ref(), max_bytes)
            .await
    })
}

/// Blocking wrapper around [`S3ConfigClient::sync_prefix`] for synchronous startup paths.
pub fn sync_prefix_blocking(
    settings: S3ConfigSettings,
    prefix: S3Uri,
    dest: PathBuf,
    mut state: SyncState,
    limits: SyncLimits,
) -> Result<(SyncState, SyncReport), S3ConfigError> {
    run_isolated(move || async move {
        let client = S3ConfigClient::new(&settings).await?;
        let report = client
            .sync_prefix(&prefix, &dest, &mut state, limits)
            .await?;
        Ok((state, report))
    })
}

/// Test helpers for populating and versioning S3 buckets in integration tests (SeaweedFS or AWS
/// Emulator).
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use aws_sdk_s3::error::DisplayErrorContext;
    use aws_sdk_s3::primitives::ByteStream;
    use aws_sdk_s3::types::{BucketVersioningStatus, VersioningConfiguration};

    use super::{ObjectVersion, S3ConfigClient, S3ConfigError, S3ConfigSettings, s3_error};
    use crate::BucketConfig;

    /// Builds [`S3ConfigSettings`] targeting `ACE_RS_TEST_S3_EMULATOR_ENDPOINT` (when set, using
    /// the AWS credential chain / emulator config) or the dev stack's `ACE_RS_BUCKET_*` bucket.
    /// Returns `(settings, bucket, supports_versioning)`.
    pub fn test_target() -> Result<(S3ConfigSettings, String, bool), S3ConfigError> {
        if let Ok(endpoint) = std::env::var("ACE_RS_TEST_S3_EMULATOR_ENDPOINT")
            && !endpoint.trim().is_empty()
        {
            let settings = S3ConfigSettings::from_lookup(&|k| match k {
                super::CONFIG_ENDPOINT_VAR => Some(endpoint.clone()),
                super::CONFIG_REGION_VAR => std::env::var("AWS_REGION")
                    .ok()
                    .or_else(|| Some("us-east-1".to_owned())),
                super::CONFIG_PATH_STYLE_VAR => Some("true".to_owned()),
                _ => None,
            })?;
            let bucket = std::env::var("ACE_RS_TEST_S3_EMULATOR_BUCKET")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "ace-rs-config-test".to_owned());
            return Ok((settings, bucket, true));
        }
        let cfg = BucketConfig::from_env().map_err(|e| S3ConfigError::Config(e.to_string()))?;
        let settings = S3ConfigSettings {
            endpoint: cfg.endpoint,
            path_style: cfg.path_style,
            access: cfg.access,
        };
        Ok((settings, cfg.bucket, false))
    }

    /// Creates `bucket` if it does not already exist.
    pub async fn ensure_bucket(client: &S3ConfigClient, bucket: &str) -> Result<(), S3ConfigError> {
        match client.s3.head_bucket().bucket(bucket).send().await {
            Ok(_) => Ok(()),
            Err(_) => match client.s3.create_bucket().bucket(bucket).send().await {
                Ok(_) => Ok(()),
                Err(e) => {
                    let msg = DisplayErrorContext(&e).to_string();
                    if msg.contains("BucketAlreadyOwnedByYou")
                        || msg.contains("BucketAlreadyExists")
                    {
                        Ok(())
                    } else {
                        Err(S3ConfigError::S3 {
                            operation: "CreateBucket",
                            uri: format!("s3://{bucket}"),
                            summary: "CreateBucket failed".to_owned(),
                            message: msg,
                        })
                    }
                }
            },
        }
    }

    /// Enables S3 bucket versioning on `bucket` (supported by AWS S3 and AWS Emulator).
    pub async fn enable_versioning(
        client: &S3ConfigClient,
        bucket: &str,
    ) -> Result<(), S3ConfigError> {
        client
            .s3
            .put_bucket_versioning()
            .bucket(bucket)
            .versioning_configuration(
                VersioningConfiguration::builder()
                    .status(BucketVersioningStatus::Enabled)
                    .build(),
            )
            .send()
            .await
            .map_err(|e| {
                s3_error(
                    "PutBucketVersioning",
                    &super::S3Uri {
                        bucket: bucket.to_owned(),
                        key: String::new(),
                    },
                    &e,
                )
            })?;
        Ok(())
    }

    /// Uploads `bytes` to `s3://<bucket>/<key>` and returns the resulting version metadata.
    pub async fn put_object(
        client: &S3ConfigClient,
        bucket: &str,
        key: &str,
        bytes: impl Into<Vec<u8>>,
    ) -> Result<ObjectVersion, S3ConfigError> {
        let resp = client
            .s3
            .put_object()
            .bucket(bucket)
            .key(key)
            .body(ByteStream::from(bytes.into()))
            .send()
            .await
            .map_err(|e| {
                s3_error(
                    "PutObject",
                    &super::S3Uri {
                        bucket: bucket.to_owned(),
                        key: key.to_owned(),
                    },
                    &e,
                )
            })?;
        Ok(ObjectVersion {
            etag: resp.e_tag().map(str::to_owned),
            version_id: resp.version_id().map(str::to_owned),
        })
    }

    /// Deletes `s3://<bucket>/<key>`.
    pub async fn delete_object(
        client: &S3ConfigClient,
        bucket: &str,
        key: &str,
    ) -> Result<(), S3ConfigError> {
        client
            .s3
            .delete_object()
            .bucket(bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| {
                s3_error(
                    "DeleteObject",
                    &super::S3Uri {
                        bucket: bucket.to_owned(),
                        key: key.to_owned(),
                    },
                    &e,
                )
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_uri_parsing_accepts_objects_and_prefixes_and_rejects_bad_forms() {
        let obj = S3Uri::parse_object("s3://my-bucket/env/overlay.yaml").expect("object");
        assert_eq!(obj.bucket, "my-bucket");
        assert_eq!(obj.key, "env/overlay.yaml");
        assert_eq!(obj.to_string(), "s3://my-bucket/env/overlay.yaml");

        let root_prefix = S3Uri::parse_prefix("s3://my-bucket").expect("bucket root");
        assert_eq!(root_prefix.bucket, "my-bucket");
        assert_eq!(root_prefix.key, "");
        assert_eq!(root_prefix.list_prefix(), "");

        let sub_prefix = S3Uri::parse_prefix("s3://my-bucket/signatures").expect("prefix");
        assert_eq!(sub_prefix.list_prefix(), "signatures/");

        assert!(S3Uri::parse_object("s3://my-bucket").is_err());
        assert!(S3Uri::parse_object("s3://my-bucket/").is_err());
        assert!(S3Uri::parse_object("s3:///key").is_err());
        assert!(S3Uri::parse_object("/etc/ace-rs/overlay.yaml").is_err());
        assert!(S3Uri::parse_prefix("s3://").is_err());
    }

    #[test]
    fn rel_path_validation_rejects_traversal() {
        assert!(validate_rel_path("hunts/splunk/example.yaml").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "../escape.yaml",
            "a/../b.yaml",
            "a\\b.yaml",
            "a\0b.yaml",
            ".",
        ] {
            assert!(
                validate_rel_path(bad).is_err(),
                "expected {bad:?} to be refused"
            );
        }
    }

    #[test]
    fn settings_default_path_style_follows_endpoint_presence() {
        let aws = S3ConfigSettings::from_lookup(&|_| None).expect("default");
        assert_eq!(aws.endpoint, None);
        assert!(!aws.path_style);

        let local = S3ConfigSettings::from_lookup(&|k| {
            (k == "AWS_ENDPOINT_URL").then(|| "https://127.0.0.1:9297".to_owned())
        })
        .expect("emulator");
        assert_eq!(local.endpoint.as_deref(), Some("https://127.0.0.1:9297"));
        assert!(local.path_style);

        let bad_bool = S3ConfigSettings::from_lookup(&|k| {
            (k == CONFIG_PATH_STYLE_VAR).then(|| "maybe".to_owned())
        });
        assert!(bad_bool.is_err());
    }
}
