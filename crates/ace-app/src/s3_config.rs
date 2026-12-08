//! Loading and polling versioned S3 configuration and signatures data (PLAN.md 8.4).
//!
//! `ACE_RS_OVERLAY`, `ACE_RS_OBSERVABLE_TYPES`, module `settings_file`s, modifier `rules_file` and
//! `ACE_RS_SIGNATURES_S3` may name an `s3://<bucket>/<key>` or `s3://<bucket>/<prefix>` URI.
//!
//! - At cold start, the overlay and observable types are read directly from S3, any `s3://`
//!   `settings_file` or `rules_file` referenced by the overlay is materialized to a local mirror
//!   directory (rewriting the overlay's paths to the mirrored files so `ace-sdk` and `ace-core`
//!   need no S3 dependency), and `ACE_RS_SIGNATURES_S3` (when set) is synced to a local directory.
//! - In long-running processes (`ace serve`, pools, `ace hunter`), background pollers check S3
//!   every `ACE_RS_CONFIG_POLL_SECONDS` (default 60 s, matching PLAN.md decisions 65 and 66) using
//!   `VersionId`/`ETag` metadata and atomically replace mirrored files when a new version appears,
//!   so existing file watchers (`pools::on_settings_change`, `hooks::watch_rules`,
//!   `types_file::watch`) pick up the update without a restart.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ace_sdk::Overlay;
use ace_store::s3_config::{
    ObjectVersion, S3ConfigClient, S3ConfigSettings, S3Uri, SyncLimits, SyncState,
    fetch_object_blocking, is_s3_uri, sync_prefix_blocking, write_atomic,
};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

/// How often long-running processes poll S3 for new config or signatures versions, in seconds.
pub const CONFIG_POLL_VAR: &str = "ACE_RS_CONFIG_POLL_SECONDS";
/// Default S3 config poll interval (PLAN.md decisions 65 and 66).
pub const DEFAULT_CONFIG_POLL: Duration = Duration::from_secs(60);
/// Optional `s3://<bucket>/<prefix>` holding signatures data (hunts, analyst_data, etc.).
pub const SIGNATURES_S3_VAR: &str = "ACE_RS_SIGNATURES_S3";
/// Optional local directory where S3 config and signatures files are mirrored.
pub const CONFIG_MIRROR_DIR_VAR: &str = "ACE_RS_CONFIG_DIR";
/// Maximum overlay size read from S3 (4 MiB).
pub const MAX_OVERLAY_BYTES: u64 = 4 << 20;

/// Configured poll interval for S3 config and signatures watchers.
pub fn poll_interval() -> Duration {
    std::env::var(CONFIG_POLL_VAR)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_CONFIG_POLL)
}

/// Mirror directory for materialized S3 files (`ACE_RS_CONFIG_DIR`, or a per-process directory
/// under the system temporary directory).
pub fn mirror_dir() -> PathBuf {
    std::env::var_os(CONFIG_MIRROR_DIR_VAR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::temp_dir().join(format!("ace-rs-config-{}", std::process::id()))
        })
}

/// Optional S3 prefix URI configured via [`SIGNATURES_S3_VAR`].
pub fn signatures_s3_from_env() -> Option<String> {
    std::env::var(SIGNATURES_S3_VAR)
        .ok()
        .filter(|v| !v.trim().is_empty())
}

/// TCP port for the S3 config endpoint (`ACE_RS_CONFIG_ENDPOINT`, `AWS_ENDPOINT_URL`, or 443 for
/// AWS S3), so a contained lookup pool can allow outbound config polling.
pub fn config_endpoint_port() -> u16 {
    let endpoint = std::env::var(ace_store::s3_config::CONFIG_ENDPOINT_VAR)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("AWS_ENDPOINT_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
    endpoint_port(endpoint.as_deref())
}

pub(crate) fn endpoint_port(endpoint: Option<&str>) -> u16 {
    let Some(endpoint) = endpoint else {
        return 443;
    };
    if let Ok(url) = reqwest::Url::parse(endpoint)
        && let Some(port) = url.port_or_known_default()
    {
        return port;
    }
    443
}

/// Reads UTF-8 text from either a local path or an `s3://<bucket>/<key>` URI.
pub fn read_text(source: &str, max_bytes: u64) -> Result<String, String> {
    if is_s3_uri(source) {
        let settings = S3ConfigSettings::from_env().map_err(|e| e.to_string())?;
        read_text_with(source, max_bytes, settings)
    } else {
        std::fs::read_to_string(source).map_err(|e| format!("reading {source}: {e}"))
    }
}

/// Reads an `s3://` text object using explicit [`S3ConfigSettings`] (for tests).
pub fn read_text_with(
    source: &str,
    max_bytes: u64,
    settings: S3ConfigSettings,
) -> Result<String, String> {
    let uri = S3Uri::parse_object(source).map_err(|e| e.to_string())?;
    let fetched = fetch_object_blocking(settings, uri, max_bytes).map_err(|e| e.to_string())?;
    String::from_utf8(fetched.bytes).map_err(|e| format!("{source} is not UTF-8: {e}"))
}

/// Reads an overlay's YAML text from either a local path or an `s3://<bucket>/<key>` URI.
pub fn read_overlay_text(source: &str) -> Result<String, String> {
    read_text(source, MAX_OVERLAY_BYTES)
}

/// Reads an `s3://` overlay using explicit [`S3ConfigSettings`] (for tests).
pub fn read_overlay_text_with(source: &str, settings: S3ConfigSettings) -> Result<String, String> {
    read_text_with(source, MAX_OVERLAY_BYTES, settings)
}

/// Reads and parses an [`Overlay`] from a local path or `s3://` URI.
pub fn read_overlay(source: &str) -> Result<Overlay, String> {
    let text = read_overlay_text(source)?;
    Overlay::from_yaml(&text).map_err(|e| format!("{source}: {e}"))
}

/// Returns whether `overlay` references any `s3://` `settings_file` or modifier `rules_file`.
pub fn overlay_has_s3_files(overlay: &Overlay) -> bool {
    let has_s3 = |field: &Option<String>| field.as_deref().is_some_and(is_s3_uri);
    if overlay
        .hooks
        .observable_modifier
        .as_ref()
        .is_some_and(|m| has_s3(&m.rules_file))
    {
        return true;
    }
    overlay.modules.values().any(|section| {
        has_s3(&section.settings_file)
            || section
                .instances
                .values()
                .any(|instance| has_s3(&instance.settings_file))
    })
}

/// Materializes any `s3://` `settings_file` or `rules_file` in `overlay` using environment S3
/// settings. Returns an empty list without reading S3 settings when `overlay` has no `s3://` paths.
pub fn materialize_overlay_s3_files_from_env(
    overlay: &mut Overlay,
    mirror_dir: &Path,
) -> Result<Vec<MirroredFile>, String> {
    if !overlay_has_s3_files(overlay) {
        return Ok(Vec::new());
    }
    let settings = S3ConfigSettings::from_env().map_err(|e| e.to_string())?;
    materialize_overlay_s3_files(overlay, mirror_dir, settings)
}

/// One `s3://` config file referenced inside the overlay (`settings_file` or `rules_file`),
/// mirrored to `local_path` and watched for new S3 versions.
#[derive(Debug, Clone)]
pub struct MirroredFile {
    pub uri: S3Uri,
    pub local_path: PathBuf,
    pub max_bytes: u64,
    pub seen: Option<ObjectVersion>,
    pub(crate) failing: Option<String>,
}

/// Deterministic mirror path under `mirror_dir` for an S3 URI.
fn mirror_path_for(mirror_dir: &Path, uri: &S3Uri) -> PathBuf {
    let digest: String = Sha256::digest(uri.to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    mirror_dir.join("files").join(format!("{digest}.yaml"))
}

/// Finds every `s3://` `settings_file` and modifier `rules_file` in `overlay`, fetches each one
/// into `mirror_dir` (when reachable), rewrites the overlay paths to the local mirror paths, and
/// returns the list of mirrored files to poll in long-running processes.
///
/// An S3 file that cannot be read at startup is logged at ERROR and its path is still rewritten to
/// the mirror location so the module falls back to its inline settings (PLAN.md decision 65) and
/// picks up the file as soon as S3 becomes reachable.
pub fn materialize_overlay_s3_files(
    overlay: &mut Overlay,
    mirror_dir: &Path,
    settings: S3ConfigSettings,
) -> Result<Vec<MirroredFile>, String> {
    let mut targets: BTreeMap<S3Uri, (PathBuf, u64)> = BTreeMap::new();
    let mut register = |field: &mut Option<String>, max_bytes: u64| -> Result<(), String> {
        let Some(raw) = field.as_deref() else {
            return Ok(());
        };
        if !is_s3_uri(raw) {
            return Ok(());
        }
        let uri = S3Uri::parse_object(raw).map_err(|e| e.to_string())?;
        let local = mirror_path_for(mirror_dir, &uri);
        targets
            .entry(uri)
            .and_modify(|(_, limit)| *limit = (*limit).max(max_bytes))
            .or_insert_with(|| (local.clone(), max_bytes));
        *field = Some(local.display().to_string());
        Ok(())
    };

    for section in overlay.modules.values_mut() {
        register(
            &mut section.settings_file,
            ace_sdk::overlay::MAX_SETTINGS_FILE_BYTES,
        )?;
        for instance in section.instances.values_mut() {
            register(
                &mut instance.settings_file,
                ace_sdk::overlay::MAX_SETTINGS_FILE_BYTES,
            )?;
        }
    }
    if let Some(modifier) = overlay.hooks.observable_modifier.as_mut() {
        register(
            &mut modifier.rules_file,
            ace_sdk::hooks::MAX_RULES_FILE_BYTES,
        )?;
    }

    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let files_dir = mirror_dir.join("files");
    std::fs::create_dir_all(&files_dir)
        .map_err(|e| format!("creating {}: {e}", files_dir.display()))?;

    let mut mirrored = Vec::with_capacity(targets.len());
    for (uri, (local_path, max_bytes)) in targets {
        match fetch_object_blocking(settings.clone(), uri.clone(), max_bytes) {
            Ok(fetched) => {
                write_file_atomic_sync(&local_path, &fetched.bytes)?;
                tracing::info!(
                    uri = %uri,
                    path = %local_path.display(),
                    version_id = ?fetched.version.version_id,
                    etag = ?fetched.version.etag,
                    "loaded S3 config file"
                );
                mirrored.push(MirroredFile {
                    uri,
                    local_path,
                    max_bytes,
                    seen: Some(fetched.version),
                    failing: None,
                });
            }
            Err(e) => {
                let key = e.stable_reason();
                tracing::error!(
                    uri = %uri,
                    "reading S3 config file failed at startup; using inline settings until S3 responds: {e}"
                );
                mirrored.push(MirroredFile {
                    uri,
                    local_path,
                    max_bytes,
                    seen: None,
                    failing: Some(key),
                });
            }
        }
    }
    Ok(mirrored)
}

fn write_file_atomic_sync(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", dest.display()))?;
    std::fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = parent.join(format!(".{name}.{}.{nonce}.tmp", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, dest)
    })();
    if let Err(e) = res {
        if let Err(rm) = std::fs::remove_file(&tmp)
            && rm.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(path = %tmp.display(), "removing temp config file failed: {rm}");
        }
        return Err(format!("writing {}: {e}", dest.display()));
    }
    Ok(())
}

/// Runs one poll cycle over `files`, atomically replacing any file whose S3 version changed.
/// Returns the number of files updated.
pub async fn poll_mirrored_files_once(
    files: &mut [MirroredFile],
    client: &S3ConfigClient,
) -> usize {
    let mut updated = 0;
    for file in files {
        match client
            .fetch_if_changed(&file.uri, file.seen.as_ref(), file.max_bytes)
            .await
        {
            Ok(Some(fetched)) => match write_atomic(&file.local_path, &fetched.bytes).await {
                Ok(()) => {
                    if let Some(was) = file.failing.take() {
                        tracing::info!(
                            uri = %file.uri,
                            was,
                            "S3 config file reads again"
                        );
                    }
                    tracing::info!(
                        uri = %file.uri,
                        path = %file.local_path.display(),
                        version_id = ?fetched.version.version_id,
                        etag = ?fetched.version.etag,
                        "updated mirrored S3 config file"
                    );
                    file.seen = Some(fetched.version);
                    updated += 1;
                }
                Err(e) => {
                    let key = e.stable_reason();
                    if file.failing.as_ref() != Some(&key) {
                        tracing::error!(
                            uri = %file.uri,
                            "writing updated S3 config file failed; keeping prior copy: {e}"
                        );
                        file.failing = Some(key);
                    }
                }
            },
            Ok(None) => {
                if let Some(was) = file.failing.take() {
                    tracing::info!(uri = %file.uri, was, "S3 config file reads again");
                }
            }
            Err(e) => {
                let key = e.stable_reason();
                if file.failing.as_ref() != Some(&key) {
                    tracing::error!(
                        uri = %file.uri,
                        "polling S3 config file failed; keeping prior copy: {e}"
                    );
                    file.failing = Some(key);
                }
            }
        }
    }
    updated
}

/// Background task that polls S3 every `poll` until `stop` and updates mirrored files atomically.
pub async fn watch_mirrored_files(
    mut files: Vec<MirroredFile>,
    settings: S3ConfigSettings,
    poll: Duration,
    stop: CancellationToken,
) {
    if files.is_empty() {
        return;
    }
    let client = match S3ConfigClient::new(&settings).await {
        Ok(client) => client,
        Err(e) => {
            tracing::error!("S3 config watcher could not start: {e}");
            return;
        }
    };
    tracing::info!(
        count = files.len(),
        poll_seconds = poll.as_secs(),
        "watching mirrored S3 config files"
    );
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(poll) => {}
        }
        let _ = poll_mirrored_files_once(&mut files, &client).await;
    }
}

/// Syncs `ACE_RS_SIGNATURES_S3` (when set) into `dest` at cold start.
pub fn sync_signatures_s3(
    prefix_uri: &str,
    dest: &Path,
    settings: S3ConfigSettings,
) -> Result<(S3Uri, SyncState), String> {
    let prefix = S3Uri::parse_prefix(prefix_uri).map_err(|e| e.to_string())?;
    let (state, report) = sync_prefix_blocking(
        settings,
        prefix.clone(),
        dest.to_path_buf(),
        SyncState::default(),
        SyncLimits::default(),
    )
    .map_err(|e| e.to_string())?;
    tracing::info!(
        uri = %prefix,
        dest = %dest.display(),
        downloaded = report.downloaded,
        removed = report.removed,
        unchanged = report.unchanged,
        "synced signatures data from S3"
    );
    Ok((prefix, state))
}

/// Background task that polls an S3 signatures prefix every `poll` until `stop`.
pub async fn watch_signatures_s3(
    prefix: S3Uri,
    dest: PathBuf,
    mut state: SyncState,
    settings: S3ConfigSettings,
    poll: Duration,
    stop: CancellationToken,
) {
    let client = match S3ConfigClient::new(&settings).await {
        Ok(client) => client,
        Err(e) => {
            tracing::error!(uri = %prefix, "S3 signatures watcher could not start: {e}");
            return;
        }
    };
    let mut failing: Option<String> = None;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(poll) => {}
        }
        match client
            .sync_prefix(&prefix, &dest, &mut state, SyncLimits::default())
            .await
        {
            Ok(report) => {
                if let Some(was) = failing.take() {
                    tracing::info!(uri = %prefix, was, "S3 signatures prefix syncs again");
                }
                if report.downloaded > 0 || report.removed > 0 {
                    tracing::info!(
                        uri = %prefix,
                        downloaded = report.downloaded,
                        removed = report.removed,
                        unchanged = report.unchanged,
                        "updated signatures data from S3"
                    );
                }
            }
            Err(e) => {
                let key = e.stable_reason();
                if failing.as_ref() != Some(&key) {
                    tracing::error!(
                        uri = %prefix,
                        "polling S3 signatures prefix failed; keeping prior files: {e}"
                    );
                    failing = Some(key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ace_store::s3_config::testing::{
        delete_object, enable_versioning, ensure_bucket, put_object, test_target,
    };

    use super::*;

    fn test_prefix() -> String {
        format!("app-s3-config-{}", uuid::Uuid::new_v4().simple())
    }

    #[test]
    fn endpoint_port_parses_custom_and_default_ports() {
        assert_eq!(endpoint_port(None), 443);
        assert_eq!(endpoint_port(Some("https://127.0.0.1:9297")), 9297);
        assert_eq!(endpoint_port(Some("http://bucket:8333")), 8333);
        assert_eq!(
            endpoint_port(Some("https://s3.us-east-1.amazonaws.com")),
            443
        );
        assert_eq!(endpoint_port(Some("http://localhost")), 80);
    }

    /// PLAN.md 8.4: cold start loads overlay, module `settings_file`, modifier `rules_file`,
    /// `ACE_RS_OBSERVABLE_TYPES` and signatures data from S3; subsequent polls skip unchanged
    /// versions and apply new object versions without restart.
    #[tokio::test]
    async fn s3_overlay_settings_rules_types_and_signatures_cold_start_and_live_poll() {
        ace_results::install_types(&[]).expect("builtin types");
        let (settings, bucket, supports_versioning) = test_target().expect("S3 test target");
        let client = S3ConfigClient::new(&settings).await.expect("S3 client");
        ensure_bucket(&client, &bucket).await.expect("bucket");
        if supports_versioning {
            enable_versioning(&client, &bucket)
                .await
                .expect("enable versioning");
        }

        let prefix = test_prefix();
        let overlay_key = format!("{prefix}/overlay.yaml");
        let settings_key = format!("{prefix}/module_settings.yaml");
        let rules_key = format!("{prefix}/modifier_rules.yaml");
        let types_key = format!("{prefix}/observable_types.yaml");
        let sig_hunt_a = format!("{prefix}/signatures/hunts/splunk/hunt_a.yaml");
        let sig_hunt_b = format!("{prefix}/signatures/hunts/splunk/hunt_b.yaml");

        let settings_uri = format!("s3://{bucket}/{settings_key}");
        let rules_uri = format!("s3://{bucket}/{rules_key}");
        let overlay_uri = format!("s3://{bucket}/{overlay_key}");
        let types_uri = S3Uri {
            bucket: bucket.clone(),
            key: types_key.clone(),
        };
        let sigs_uri = format!("s3://{bucket}/{prefix}/signatures");

        let overlay_yaml = format!(
            concat!(
                "modules:\n",
                "  example_line_counter:\n",
                "    settings:\n",
                "      max_bytes: 100\n",
                "    settings_file: {settings}\n",
                "hooks:\n",
                "  observable_modifier:\n",
                "    rules_file: {rules}\n",
            ),
            settings = settings_uri,
            rules = rules_uri,
        );
        let settings_v1 = "max_bytes: 2048\n";
        let rules_v1 = "\
rules:
  - name: s3 rule v1
    uuid: 11111111-2222-4333-8444-555555555551
    conditions:
      observable_types: [fqdn]
      value_pattern: 'v1\\.example$'
    actions:
      add_tags: [s3_v1]
";
        let custom_type_v1 = format!("zz_s3_v1_{}", &prefix[prefix.len() - 8..]);
        let custom_type_v2 = format!("zz_s3_v2_{}", &prefix[prefix.len() - 8..]);
        let types_v1 = format!("types:\n  {custom_type_v1}:\n    extends: fqdn\n");

        put_object(&client, &bucket, &overlay_key, overlay_yaml.into_bytes())
            .await
            .expect("put overlay");
        let settings_ver1 = put_object(&client, &bucket, &settings_key, settings_v1.as_bytes())
            .await
            .expect("put settings v1");
        put_object(&client, &bucket, &rules_key, rules_v1.as_bytes())
            .await
            .expect("put rules v1");
        let types_ver1 = put_object(&client, &bucket, &types_key, types_v1.as_bytes())
            .await
            .expect("put types v1");
        put_object(&client, &bucket, &sig_hunt_a, b"rule: a-v1\n".to_vec())
            .await
            .expect("put hunt a");

        // 1. Cold start: overlay, mirrored settings_file + rules_file, observable types, signatures.
        let text = read_overlay_text_with(&overlay_uri, settings.clone()).expect("read S3 overlay");
        let mut overlay = Overlay::from_yaml(&text).expect("parse S3 overlay");
        assert!(overlay_has_s3_files(&overlay));

        let mirror = tempfile::tempdir().expect("mirror dir");
        let mut mirrored =
            materialize_overlay_s3_files(&mut overlay, mirror.path(), settings.clone())
                .expect("materialize S3 files");
        assert_eq!(mirrored.len(), 2);
        assert!(
            !overlay_has_s3_files(&overlay),
            "materialized overlay must hold local mirror paths"
        );
        if supports_versioning {
            assert!(
                settings_ver1.version_id.is_some(),
                "versioned bucket must assign a VersionId"
            );
            assert!(
                types_ver1.version_id.is_some(),
                "versioned bucket must assign a VersionId"
            );
        }

        // Verify module settings_file applied via Overlay::components.
        let manifests = vec![ace_sdk::example::LINE_COUNTER_MANIFEST];
        let components = overlay.components(&manifests).expect("components v1");
        assert_eq!(
            components[0]
                .settings
                .as_ref()
                .and_then(|v| v.get("max_bytes"))
                .and_then(serde_json::Value::as_u64),
            Some(2048)
        );

        // Verify modifier rules_file loaded from mirrored file.
        let hooks_v1 = ace_core::hooks::Hooks::from_section(&overlay.hooks);
        let modifier_v1 = hooks_v1.modifier().expect("modifier hook enabled");
        assert!(modifier_v1.has_file());
        assert_eq!(modifier_v1.now().rules().len(), 1);
        assert_eq!(modifier_v1.now().rules()[0].name, "s3 rule v1");

        // Verify observable types loaded from S3.
        let (mut types_version, mut types_bytes, mut types_failing) = (None, None, None);
        crate::types_file::poll_s3_once(
            &types_uri,
            &settings,
            &mut types_version,
            &mut types_bytes,
            &mut types_failing,
        );
        assert!(
            types_failing.is_none(),
            "types poll error: {types_failing:?}"
        );
        assert!(
            custom_type_v1
                .parse::<ace_results::ObservableKind>()
                .is_ok(),
            "cold-start S3 observable type must be installed"
        );

        // Verify signatures prefix synced from S3.
        let sig_dest = mirror.path().join("signatures");
        let (sig_prefix, mut sig_state) =
            sync_signatures_s3(&sigs_uri, &sig_dest, settings.clone()).expect("sync signatures");
        assert_eq!(
            std::fs::read_to_string(sig_dest.join("hunts/splunk/hunt_a.yaml")).unwrap(),
            "rule: a-v1\n"
        );

        // 2. Unchanged poll: zero updates.
        assert_eq!(poll_mirrored_files_once(&mut mirrored, &client).await, 0);

        // 3. Publish new object versions in S3 and poll without restart.
        let settings_ver2 = put_object(
            &client,
            &bucket,
            &settings_key,
            b"max_bytes: 4096\n".to_vec(),
        )
        .await
        .expect("put settings v2");
        let rules_v2 = "\
rules:
  - name: s3 rule v2
    uuid: 11111111-2222-4333-8444-555555555552
    conditions:
      observable_types: [fqdn]
      value_pattern: 'v2\\.example$'
    actions:
      add_tags: [s3_v2]
";
        put_object(&client, &bucket, &rules_key, rules_v2.as_bytes())
            .await
            .expect("put rules v2");
        let types_v2 = format!(
            "types:\n  {custom_type_v1}:\n    extends: fqdn\n  {custom_type_v2}:\n    extends: fqdn\n"
        );
        let types_ver2 = put_object(&client, &bucket, &types_key, types_v2.as_bytes())
            .await
            .expect("put types v2");
        put_object(&client, &bucket, &sig_hunt_b, b"rule: b-v1\n".to_vec())
            .await
            .expect("put hunt b");
        delete_object(&client, &bucket, &sig_hunt_a)
            .await
            .expect("delete hunt a");

        if supports_versioning {
            assert_ne!(settings_ver2.version_id, settings_ver1.version_id);
            assert_ne!(types_ver2.version_id, types_ver1.version_id);
        }

        // Mirrored files update atomically on next poll.
        assert_eq!(poll_mirrored_files_once(&mut mirrored, &client).await, 2);
        let components_v2 = overlay.components(&manifests).expect("components v2");
        assert_eq!(
            components_v2[0]
                .settings
                .as_ref()
                .and_then(|v| v.get("max_bytes"))
                .and_then(serde_json::Value::as_u64),
            Some(4096)
        );
        let hooks_v2 = ace_core::hooks::Hooks::from_section(&overlay.hooks);
        let modifier_v2 = hooks_v2.modifier().expect("modifier v2");
        assert_eq!(modifier_v2.now().rules()[0].name, "s3 rule v2");

        // Observable types pick up the new version on next poll without restart.
        crate::types_file::poll_s3_once(
            &types_uri,
            &settings,
            &mut types_version,
            &mut types_bytes,
            &mut types_failing,
        );
        assert!(
            types_failing.is_none(),
            "types poll v2 error: {types_failing:?}"
        );
        assert!(
            custom_type_v2
                .parse::<ace_results::ObservableKind>()
                .is_ok(),
            "new S3 observable type version must merge without restart"
        );

        // Signatures prefix poll downloads hunt_b and removes deleted hunt_a.
        let sig_report = client
            .sync_prefix(
                &sig_prefix,
                &sig_dest,
                &mut sig_state,
                SyncLimits::default(),
            )
            .await
            .expect("poll signatures");
        assert_eq!(sig_report.downloaded, 1);
        assert_eq!(sig_report.removed, 1);
        assert!(!sig_dest.join("hunts/splunk/hunt_a.yaml").exists());
        assert_eq!(
            std::fs::read_to_string(sig_dest.join("hunts/splunk/hunt_b.yaml")).unwrap(),
            "rule: b-v1\n"
        );

        // Clean up test objects.
        for key in [
            &overlay_key,
            &settings_key,
            &rules_key,
            &types_key,
            &sig_hunt_b,
        ] {
            delete_object(&client, &bucket, key).await.expect("cleanup");
        }
    }

    /// Failure paths: missing S3 `settings_file` at startup falls back to inline settings with an
    /// ERROR log, recovers at INFO once the object appears; a later deletion logs ERROR once (not
    /// repeated on subsequent polls), keeps the prior mirrored file on disk, and logs INFO on
    /// recovery. Same for S3 `ACE_RS_OBSERVABLE_TYPES`.
    #[tokio::test]
    async fn s3_config_failure_paths_log_error_once_keep_prior_state_and_recover_at_info() {
        ace_results::install_types(&[]).expect("builtin types");
        let (settings, bucket, _) = test_target().expect("S3 test target");
        let client = S3ConfigClient::new(&settings).await.expect("S3 client");
        ensure_bucket(&client, &bucket).await.expect("bucket");

        let prefix = test_prefix();
        let settings_key = format!("{prefix}/late_settings.yaml");
        let types_key = format!("{prefix}/late_types.yaml");
        let settings_uri = format!("s3://{bucket}/{settings_key}");
        let types_uri = S3Uri {
            bucket: bucket.clone(),
            key: types_key.clone(),
        };

        let overlay_yaml = format!(
            concat!(
                "modules:\n",
                "  example_line_counter:\n",
                "    settings:\n",
                "      max_bytes: 111\n",
                "    settings_file: {settings}\n",
            ),
            settings = settings_uri,
        );
        let mut overlay = Overlay::from_yaml(&overlay_yaml).expect("parse overlay");
        let mirror = tempfile::tempdir().expect("mirror dir");

        // Startup when S3 settings_file is missing logs ERROR and falls back to inline settings.
        let (mirrored_res, startup_logs) = ace_testkit::capture_logs(|| {
            materialize_overlay_s3_files(&mut overlay, mirror.path(), settings.clone())
        });
        let mut mirrored =
            mirrored_res.expect("materialize must not fail startup on missing S3 settings_file");
        assert!(
            startup_logs.contains("ERROR") && startup_logs.contains("using inline settings"),
            "expected startup ERROR log: {startup_logs}"
        );
        let manifests = vec![ace_sdk::example::LINE_COUNTER_MANIFEST];
        let components = overlay.components(&manifests).expect("inline fallback");
        assert_eq!(
            components[0]
                .settings
                .as_ref()
                .and_then(|v| v.get("max_bytes"))
                .and_then(serde_json::Value::as_u64),
            Some(111)
        );

        // Once the S3 object appears, polling fetches it and logs recovery at INFO.
        put_object(
            &client,
            &bucket,
            &settings_key,
            b"max_bytes: 222\n".to_vec(),
        )
        .await
        .expect("put late settings");
        let updated = poll_mirrored_files_once(&mut mirrored, &client).await;
        assert_eq!(updated, 1);
        assert!(mirrored[0].failing.is_none());
        let components = overlay.components(&manifests).expect("recovered settings");
        assert_eq!(
            components[0]
                .settings
                .as_ref()
                .and_then(|v| v.get("max_bytes"))
                .and_then(serde_json::Value::as_u64),
            Some(222)
        );

        // Deleting the object causes poll to keep the prior mirrored file intact and record failing state.
        delete_object(&client, &bucket, &settings_key)
            .await
            .expect("delete settings");
        assert_eq!(poll_mirrored_files_once(&mut mirrored, &client).await, 0);
        assert!(mirrored[0].failing.is_some());
        let still_prior = overlay.components(&manifests).expect("keeps prior copy");
        assert_eq!(
            still_prior[0]
                .settings
                .as_ref()
                .and_then(|v| v.get("max_bytes"))
                .and_then(serde_json::Value::as_u64),
            Some(222)
        );

        // Missing S3 observable types file logs ERROR once, not on second poll, and recovers at INFO.
        let (mut version, mut bytes, mut failing) = (None, None, None);
        let (_, first_err) = ace_testkit::capture_logs(|| {
            crate::types_file::poll_s3_once(
                &types_uri,
                &settings,
                &mut version,
                &mut bytes,
                &mut failing,
            );
        });
        assert_eq!(
            first_err.lines().filter(|l| l.contains("ERROR")).count(),
            1,
            "first missing poll must log 1 ERROR: {first_err}"
        );
        let (_, second_err) = ace_testkit::capture_logs(|| {
            crate::types_file::poll_s3_once(
                &types_uri,
                &settings,
                &mut version,
                &mut bytes,
                &mut failing,
            );
        });
        assert_eq!(
            second_err.lines().filter(|l| l.contains("ERROR")).count(),
            0,
            "repeated missing poll must not spam ERROR: {second_err}"
        );

        let recovered_type = format!("zz_s3_rec_{}", &prefix[prefix.len() - 8..]);
        put_object(
            &client,
            &bucket,
            &types_key,
            format!("types:\n  {recovered_type}:\n    extends: fqdn\n").into_bytes(),
        )
        .await
        .expect("put recovered types");
        let (_, recovery_logs) = ace_testkit::capture_logs(|| {
            crate::types_file::poll_s3_once(
                &types_uri,
                &settings,
                &mut version,
                &mut bytes,
                &mut failing,
            );
        });
        assert!(failing.is_none());
        assert!(
            recovery_logs.contains("reads again"),
            "expected recovery INFO log: {recovery_logs}"
        );
        assert!(
            recovered_type
                .parse::<ace_results::ObservableKind>()
                .is_ok()
        );

        delete_object(&client, &bucket, &types_key)
            .await
            .expect("cleanup");
    }

    /// PLAN.md 8.4: `watch_mirrored_files` polls S3 in a long-running task, atomically applies a
    /// new object version without restart, and exits promptly when cancelled.
    #[tokio::test]
    async fn watch_mirrored_files_applies_new_s3_version_on_next_poll_and_stops_cleanly() {
        let (settings, bucket, supports_versioning) = test_target().expect("S3 test target");
        let client = S3ConfigClient::new(&settings).await.expect("S3 client");
        ensure_bucket(&client, &bucket).await.expect("bucket");
        if supports_versioning {
            enable_versioning(&client, &bucket)
                .await
                .expect("enable versioning");
        }

        let prefix = test_prefix();
        let settings_key = format!("{prefix}/live_settings.yaml");
        let settings_uri = format!("s3://{bucket}/{settings_key}");
        put_object(
            &client,
            &bucket,
            &settings_key,
            b"max_bytes: 512\n".to_vec(),
        )
        .await
        .expect("put v1");

        let overlay_yaml = format!(
            concat!(
                "modules:\n",
                "  example_line_counter:\n",
                "    settings_file: {settings}\n",
            ),
            settings = settings_uri,
        );
        let mut overlay = Overlay::from_yaml(&overlay_yaml).expect("parse overlay");
        let mirror = tempfile::tempdir().expect("mirror dir");
        let mirrored = materialize_overlay_s3_files(&mut overlay, mirror.path(), settings.clone())
            .expect("materialize");
        let local_path = mirrored[0].local_path.clone();
        assert_eq!(
            std::fs::read_to_string(&local_path).unwrap(),
            "max_bytes: 512\n"
        );

        let stop = CancellationToken::new();
        let watcher = tokio::spawn(watch_mirrored_files(
            mirrored,
            settings.clone(),
            Duration::from_millis(50),
            stop.clone(),
        ));

        // Publish a new object version while the watcher is running.
        put_object(
            &client,
            &bucket,
            &settings_key,
            b"max_bytes: 8192\n".to_vec(),
        )
        .await
        .expect("put v2");

        let started = std::time::Instant::now();
        loop {
            if std::fs::read_to_string(&local_path).ok().as_deref() == Some("max_bytes: 8192\n") {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "mirrored file did not update to new S3 version"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let manifests = vec![ace_sdk::example::LINE_COUNTER_MANIFEST];
        let components = overlay
            .components(&manifests)
            .expect("components after poll");
        assert_eq!(
            components[0]
                .settings
                .as_ref()
                .and_then(|v| v.get("max_bytes"))
                .and_then(serde_json::Value::as_u64),
            Some(8192)
        );

        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), watcher)
            .await
            .expect("watcher stopped")
            .expect("watcher did not panic");

        delete_object(&client, &bucket, &settings_key)
            .await
            .expect("cleanup");
    }
}
