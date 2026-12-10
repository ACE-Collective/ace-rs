//! The analysis cache (PLAN.md decision 26, docs/decisions/0004): ace3's analysis result cache
//! (`saq/analysis/cache.py`), with what a module opts into in `ace_sdk::cache`.
//!
//! **Where it is checked.** Where eligibility would queue a cacheable component's task on an
//! observable, the core makes the key and looks it up first, in the same transaction
//! (`Orchestrator::queue_eligible`). A row that hasn't expired is a hit: its result is written as
//! the component's, through the same code as a task's end (`Orchestrator::land_result`), marked with
//! when the task that made it ended (`analysis.results.cached_at`), and no task is queued: no lease,
//! no pool, no process. A miss queues the task, and its end keeps its result when it may be kept.
//!
//! One case waits: a module that names the files it adds after the path it analyzed
//! (`CachePaths::Named`) needs that path, and a file's path is settled only once nothing nearer the
//! root could still add one (`Api::held_for_path`, PLAN.md decision 15). When it can't be settled yet,
//! the task is queued, and its lease, which waits for the path, looks the key up again once the path is
//! settled: a hit then ends the task with the kept result and nothing goes to a pool (`Api::leased`),
//! as a type step whose bytes were typed before ends there. The same lookup at the lease finds what
//! another root kept after this task was queued. Either way the result is the same as a run's.
//!
//! **The key** (`ace_sdk::cache::key`) holds the observable's type and value, the module's name,
//! instance, `Cache::version` and analysis type, its settings block, and its extended version: the
//! entries of each list it reads that haven't expired, as they are now, and the versions of its
//! tools, files and libraries, and the ids of the images its scanners ran. Those are its pool's
//! (`ace_pool::cache`): a task's end sends them, the result is kept under them, and they are kept
//! here (`cache.probes`) for the next lookup; a scanner's image is the one its task's scan ran, as
//! the scanner pool read it (`crate::scans::image_ids`). Until a task of the module has ended with
//! them, a module with any has no key, and nothing is looked up.
//! ace3's key is made the same way, with each node probing its own tools.
//!
//! **What is kept**, and what isn't (`refusal`): ace3's rules, on ace-rs's envelope. ace3 has to find
//! what a module did by diffing the tree around its run; here the envelope is what it did, so it is
//! what is kept, with the sha256 of each file it adds. Each file is held in the bucket by its row
//! until the row expires (a hold `cache`, `<row id>`, with the row's expiry), so the bucket's
//! collector keeps it as it keeps a root's, and lets it go once nothing holds it.
//!
//! **Expiry.** A row's `expires_at` is its creation plus the component's time to live; a lookup takes
//! only the newest row that hasn't expired, which is what makes a time to live exact. Rows are never
//! deleted one by one: they are in a partition a day, and the scheduler's `analysis_cache_partitions`
//! task drops each day `retention_days` after it ends (35, ace3's `partition_retention_days`), which
//! must be longer than any time to live, and makes the days ahead (`maintain`).

use std::collections::BTreeMap;
use std::future::Future;
use std::io::Write as _;
use std::time::Duration;

use ace_results::ResultEnvelope;
use ace_sdk::Component;
use ace_sdk::cache::{CachePaths, KeyParts, MAX_COMPRESSED_BYTES};
use ace_sdk::overlay::AnalysisCacheSection;
use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, NaiveDateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Connection as _, PgConnection};

use crate::bucket::ALERT_FILES;
use crate::db::{Db, DbError, Tx};

/// The cache's settings: the overlay's `analysis_cache:`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheSettings {
    /// False turns the whole cache off: nothing is looked up or kept.
    pub enabled: bool,
    /// How many days after a day ends its rows are dropped.
    pub retention_days: u32,
}

impl Default for CacheSettings {
    fn default() -> Self {
        CacheSettings::from_section(&AnalysisCacheSection::default())
    }
}

impl CacheSettings {
    pub fn from_section(section: &AnalysisCacheSection) -> CacheSettings {
        CacheSettings {
            enabled: section.enabled,
            retention_days: section.retention_days,
        }
    }

    /// The cache off, as the comparison with ace3 runs.
    pub fn off() -> CacheSettings {
        CacheSettings {
            enabled: false,
            ..CacheSettings::default()
        }
    }

    /// Why these settings can't keep `components`' results, or None: a day is dropped only after
    /// the longest time to live has passed.
    pub fn check<'a>(&self, components: impl IntoIterator<Item = &'a Component>) -> Option<String> {
        let retention = std::time::Duration::from_secs(u64::from(self.retention_days) * 86_400);
        components.into_iter().find_map(|component| {
            let ttl = component.cache_ttl?;
            (ttl >= retention).then(|| {
                format!(
                    "analysis_cache.retention_days is {}, which isn't longer than {}'s time to live of \
                     {} s, so its rows would be dropped while they are live",
                    self.retention_days,
                    component.key,
                    ttl.as_secs()
                )
            })
        })
    }
}

/// True when `component`'s results are looked up and kept under `settings`.
pub fn caches(settings: &CacheSettings, component: &Component) -> bool {
    settings.enabled && component.cache_ttl.is_some() && component.manifest.cache.is_some()
}

/// A kept result.
#[derive(Debug, Clone)]
pub struct Kept {
    pub id: i64,
    pub envelope: ResultEnvelope<Value>,
    pub file_paths: Vec<i32>,
    pub files: Vec<String>,
    /// When the task that made it ended.
    pub created_at: DateTime<Utc>,
}

/// `component`'s extended version as the core holds it now for an observable with `value`: its
/// lists' entries, its keyed reads' answers and, with `probes` or else the ones its pool last sent,
/// its tools', files' and libraries' versions. None when a version it needs isn't known yet, so it
/// has no key.
pub async fn extended(
    tx: &mut Tx<'_>,
    component: &Component,
    value: &str,
    probes: Option<&BTreeMap<String, String>>,
) -> Result<Option<BTreeMap<String, String>>, DbError> {
    let Some(cache) = component.manifest.cache else {
        return Ok(None);
    };
    let mut extended = BTreeMap::new();
    for list in cache.lists {
        extended.insert(
            format!("list:{}", list.name),
            list_version(tx, list.name).await?,
        );
    }
    for read in cache.reads {
        let answer = match read.name {
            "newly-registered" => crate::nrd::answer_for(tx.conn(), value).await?,
            // `ace_sdk::cache::refusal` refuses a module keyed on any other
            _ => return Ok(None),
        };
        extended.insert(format!("read:{}", read.name), answer.to_string());
    }
    let reported = match probes {
        Some(_) => None,
        None => reported_probes(tx, &component.key).await?,
    };
    let none = BTreeMap::new();
    let probes = probes.or(reported.as_ref()).unwrap_or(&none);
    let needed = cache
        .tools
        .iter()
        .map(|tool| format!("tool:{tool}"))
        .chain(cache.files.iter().map(|file| format!("file:{file}")))
        .chain(
            cache
                .scanners
                .iter()
                .map(|scanner| format!("scanner:{scanner}")),
        );
    for name in needed {
        if !probes.contains_key(&name) {
            return Ok(None);
        }
    }
    for (name, version) in probes {
        if ["tool:", "file:", "library:", "scanner:"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            extended.insert(name.clone(), version.clone());
        }
    }
    Ok(Some(extended))
}

/// The key of `component`'s result on an observable, with `extended` (`extended`).
pub fn key(
    component: &Component,
    kind: &str,
    value: &str,
    extended: &BTreeMap<String, String>,
) -> Option<[u8; 32]> {
    let cache = component.manifest.cache?;
    // a shared connection's settings are keyed by its identity alone (a tenant, not a timeout), so
    // the module's settings are keyed without them
    let settings = component.own_settings();
    let connections = component.connection_identities();
    Some(ace_sdk::cache::key(
        kind,
        value,
        &KeyParts {
            module: component.manifest.name,
            instance: &component.key,
            version: cache.version,
            output: (
                component.manifest.output.name,
                component.manifest.output.version,
            ),
            settings: settings.as_ref(),
            extended,
            connections: &connections,
        },
    ))
}

/// A list's entries that haven't expired, as a sha256: what of the list a module's result can
/// depend on now.
async fn list_version(tx: &mut Tx<'_>, list: &str) -> Result<String, DbError> {
    let entries = sqlx::query!(
        r#"SELECT match, value, ignore_case, observable_type FROM lists.entries
           WHERE list = $1 AND (expires_at IS NULL OR expires_at > now())
           ORDER BY observable_type NULLS FIRST, match, ignore_case, value"#,
        list,
    )
    .fetch_all(tx.conn())
    .await?;
    let mut hash = Sha256::new();
    for entry in entries {
        let line = serde_json::json!([
            entry.observable_type,
            entry.r#match,
            entry.ignore_case,
            entry.value
        ]);
        hash.update(line.to_string().as_bytes());
        hash.update(b"\n");
    }
    Ok(hex(&hash.finalize()))
}

async fn reported_probes(
    tx: &mut Tx<'_>,
    module: &str,
) -> Result<Option<BTreeMap<String, String>>, DbError> {
    let probes = sqlx::query_scalar!("SELECT probes FROM cache.probes WHERE module = $1", module)
        .fetch_optional(tx.conn())
        .await?;
    Ok(probes.and_then(|probes: Value| serde_json::from_value(probes).ok()))
}

/// Keeps the versions a component's pool sent with a result, for the next lookup's key.
pub async fn record_probes(
    tx: &mut Tx<'_>,
    module: &str,
    probes: &BTreeMap<String, String>,
) -> Result<(), DbError> {
    let probes = serde_json::to_value(probes).map_err(|e| DbError::Decode(e.to_string()))?;
    sqlx::query!(
        "INSERT INTO cache.probes (module, probes) VALUES ($1, $2)
         ON CONFLICT (module) DO UPDATE SET probes = EXCLUDED.probes, reported_at = now()
         WHERE cache.probes.probes IS DISTINCT FROM EXCLUDED.probes",
        module,
        probes,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The newest row kept under `key` that hasn't expired.
pub async fn find(tx: &mut Tx<'_>, key: &[u8; 32]) -> Result<Option<Kept>, DbError> {
    let row = sqlx::query!(
        r#"SELECT id, envelope, file_paths, files, created_at FROM cache.results
           WHERE key = $1 AND expires_at > now()
           ORDER BY created_at DESC, id DESC LIMIT 1"#,
        &key[..],
    )
    .fetch_optional(tx.conn())
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    match serde_json::from_value(row.envelope) {
        Ok(envelope) => Ok(Some(Kept {
            id: row.id,
            envelope,
            file_paths: row.file_paths,
            files: row.files,
            created_at: row.created_at,
        })),
        // a row an older build kept in a form this one doesn't read is a miss
        Err(e) => {
            tracing::warn!(row = row.id, "a kept result doesn't read: {e}");
            Ok(None)
        }
    }
}

/// Why `result` can't be kept, or each of its files' places among the paths its module names files
/// at for `analyzed`, the path its task analyzed (`CachePaths::Named`), none for a module that puts
/// them under a directory named after `observable` (`CachePaths::Under`), and its size compressed.
/// `writes` is whether the task made writes to ACE's data.
pub fn refusal(
    component: &Component,
    result: &ResultEnvelope<Value>,
    writes: bool,
    observable: (ace_results::ObservableKind, &str),
    analyzed: Option<&str>,
) -> Result<(Vec<i32>, usize), String> {
    let Some(cache) = component.manifest.cache else {
        return Err("the module isn't cacheable".to_owned());
    };
    if result.error.is_some() {
        return Err("the module said it failed (error)".to_owned());
    }
    if writes {
        return Err("it wrote to ACE's data".to_owned());
    }
    if !result.others.is_empty() || !result.redirected.is_empty() {
        return Err("it adds to observables it didn't analyze or add".to_owned());
    }
    if result.root.is_some() {
        return Err("it changes its root".to_owned());
    }
    if !result.stored.is_empty() {
        return Err("it stores files for its root".to_owned());
    }
    let mut places = Vec::with_capacity(result.files.len());
    if !result.files.is_empty() {
        let names = match cache.paths {
            CachePaths::Named(names) => names,
            CachePaths::Under(dir_of) => {
                let dir = dir_of(observable.0, observable.1);
                if let Some(file) = result
                    .files
                    .iter()
                    .find(|file| !file.path.as_str().starts_with(&dir))
                {
                    return Err(format!(
                        "it adds {:?}, which isn't under {dir:?}, where it puts its files",
                        file.path.as_str()
                    ));
                }
                return size_within(result).map(|size| (Vec::new(), size));
            }
            CachePaths::Unread => {
                return Err(
                    "it adds files, and doesn't name them after its input (CachePaths)".to_owned(),
                );
            }
        };
        let Some(analyzed) = analyzed else {
            return Err("it adds files, and analyzed no file".to_owned());
        };
        let names = names(analyzed);
        for file in &result.files {
            let place = names
                .iter()
                .position(|name| name == file.path.as_str())
                .ok_or_else(|| {
                    format!(
                        "it adds {:?}, which isn't a path it names after {analyzed:?}",
                        file.path.as_str()
                    )
                })?;
            places.push(i32::try_from(place).map_err(|_| "too many paths".to_owned())?);
        }
    }
    size_within(result).map(|size| (places, size))
}

/// The result's size compressed, or why it is past what is kept.
fn size_within(result: &ResultEnvelope<Value>) -> Result<usize, String> {
    let size = compressed_size(result)?;
    if size > MAX_COMPRESSED_BYTES {
        return Err(format!(
            "it is {size} bytes compressed, past {MAX_COMPRESSED_BYTES}"
        ));
    }
    Ok(size)
}

/// The result's JSON, deflated, in bytes: what ace3's 1 MiB limit is of.
fn compressed_size(result: &ResultEnvelope<Value>) -> Result<usize, String> {
    let json = serde_json::to_vec(result).map_err(|e| e.to_string())?;
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&json).map_err(|e| e.to_string())?;
    Ok(encoder.finish().map_err(|e| e.to_string())?.len())
}

/// What to keep: a result its task ended with, under its key.
pub struct Keep<'a> {
    pub key: [u8; 32],
    pub module: &'a str,
    pub observable_type: &'a str,
    pub observable_value: &'a str,
    pub result: &'a ResultEnvelope<Value>,
    pub file_paths: Vec<i32>,
    pub ttl: std::time::Duration,
}

/// Keeps a result and holds its files for as long as it lives. Returns the row's id.
pub async fn keep(tx: &mut Tx<'_>, keep: &Keep<'_>) -> Result<i64, DbError> {
    let envelope = serde_json::to_value(keep.result).map_err(|e| DbError::Decode(e.to_string()))?;
    let files: Vec<String> = keep
        .result
        .files
        .iter()
        .map(|f| f.sha256.to_hex())
        .collect();
    let ttl = ChronoDuration::from_std(keep.ttl)
        .map_err(|_| DbError::Decode("a time to live past chrono's".to_owned()))?;
    let row = sqlx::query!(
        "INSERT INTO cache.results
             (key, module, observable_type, observable_value, envelope, file_paths, files, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, now() + $8::interval)
         RETURNING id, expires_at",
        &keep.key[..],
        keep.module,
        keep.observable_type,
        keep.observable_value,
        envelope,
        &keep.file_paths,
        &files,
        sqlx::postgres::types::PgInterval::try_from(ttl)
            .map_err(|e| DbError::Decode(format!("a time to live: {e}")))?,
    )
    .fetch_one(tx.conn())
    .await?;
    // Lock and update store.objects in ascending sha256 order so concurrent cache writes,
    // landings and root cleanup never deadlock (issue #63).
    let mut ordered_files = files;
    ordered_files.sort_unstable();
    ordered_files.dedup();
    for sha256 in &ordered_files {
        sqlx::query!(
            "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
             VALUES ($1, $2, 'cache', $3, $4)
             ON CONFLICT (pool, sha256, holder_kind, holder_id)
             DO UPDATE SET expires_at = EXCLUDED.expires_at",
            ALERT_FILES,
            sha256,
            row.id.to_string(),
            row.expires_at,
        )
        .execute(tx.conn())
        .await?;
        sqlx::query!(
            "UPDATE store.objects SET last_held_at = now() WHERE pool = $1 AND sha256 = $2",
            ALERT_FILES,
            sha256,
        )
        .execute(tx.conn())
        .await?;
    }
    Ok(row.id)
}

/// Holds a kept result's files for `root`, as a task's end does for the files its result adds.
/// False when one is gone from the bucket, or going, which makes the row a miss. It waits for an
/// object's row another transaction holds, so it is for a caller that holds no root's lock (a
/// lease's lookup, `Api::land_kept`); under the lock, `hold_files_under_root`.
pub async fn hold_files(tx: &mut Tx<'_>, root: uuid::Uuid, kept: &Kept) -> Result<bool, DbError> {
    let mut files = kept.files.clone();
    files.sort_unstable();
    files.dedup();
    let holder = root.to_string();
    for sha256 in &files {
        let present = sqlx::query_scalar!(
            r#"SELECT state = 'present' AS "present!" FROM store.objects
               WHERE pool = $1 AND sha256 = $2 FOR UPDATE"#,
            ALERT_FILES,
            sha256,
        )
        .fetch_optional(tx.conn())
        .await?;
        if present != Some(true) {
            return Ok(false);
        }
        hold_for_root(tx, &holder, sha256).await?;
    }
    Ok(true)
}

/// What `hold_files_under_root` did with a kept result's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    /// The root holds them all.
    Held,
    /// One is gone from the bucket, or going.
    Gone,
    /// Another transaction holds one's row, so nothing was held.
    Locked,
}

/// `hold_files` for a caller that holds the root's lock (eligibility's lookup,
/// `Orchestrator::try_hit`), which never waits for an object's row: every path that puts or holds
/// an object while it locks a root takes the object first (issue #48), so one waiting here could
/// hold the row this root's lock is waited for with. A row another transaction holds is skipped,
/// and the root holds none of the files; the caller queues the module's task instead, whose lease
/// lands the kept result through `hold_files` (`Api::land_kept`) before any pool sees it.
pub async fn hold_files_under_root(
    tx: &mut Tx<'_>,
    root: uuid::Uuid,
    kept: &Kept,
) -> Result<Holding, DbError> {
    let mut files = kept.files.clone();
    files.sort_unstable();
    files.dedup();
    let taken = sqlx::query!(
        r#"SELECT state = 'present' AS "present!" FROM store.objects
           WHERE pool = $1 AND sha256 = ANY($2) FOR UPDATE SKIP LOCKED"#,
        ALERT_FILES,
        &files,
    )
    .fetch_all(tx.conn())
    .await?;
    if taken.len() < files.len() {
        // a row it didn't take is gone, or another transaction's
        let there = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!" FROM store.objects WHERE pool = $1 AND sha256 = ANY($2)"#,
            ALERT_FILES,
            &files,
        )
        .fetch_one(tx.conn())
        .await?;
        return Ok(
            if usize::try_from(there).unwrap_or(usize::MAX) > taken.len() {
                Holding::Locked
            } else {
                Holding::Gone
            },
        );
    }
    if taken.iter().any(|row| !row.present) {
        return Ok(Holding::Gone);
    }
    let holder = root.to_string();
    for sha256 in &files {
        hold_for_root(tx, &holder, sha256).await?;
    }
    Ok(Holding::Held)
}

/// The root's hold on an object whose row the transaction has locked.
async fn hold_for_root(tx: &mut Tx<'_>, holder: &str, sha256: &str) -> Result<(), DbError> {
    sqlx::query!(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
         VALUES ($1, $2, 'root', $3, NULL)
         ON CONFLICT (pool, sha256, holder_kind, holder_id) DO UPDATE SET expires_at = NULL",
        ALERT_FILES,
        sha256,
        holder,
    )
    .execute(tx.conn())
    .await?;
    sqlx::query!(
        "UPDATE store.objects SET last_held_at = now() WHERE pool = $1 AND sha256 = $2",
        ALERT_FILES,
        sha256,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The kept result as `component`'s result for an observable analyzed under `analyzed`: each file
/// at its place among the paths the module names after it. None when a place isn't there, which
/// makes the row a miss.
pub fn for_path(
    component: &Component,
    kept: &Kept,
    analyzed: Option<&str>,
) -> Option<ResultEnvelope<Value>> {
    let mut envelope = kept.envelope.clone();
    if envelope.files.is_empty() {
        return Some(envelope);
    }
    let names = match component.manifest.cache?.paths {
        CachePaths::Named(names) => names,
        // named after the observable, which is the same in the new root
        CachePaths::Under(_) => return Some(envelope),
        CachePaths::Unread => return None,
    };
    let names = names(analyzed?);
    if kept.file_paths.len() != envelope.files.len() {
        return None;
    }
    for (file, place) in envelope.files.iter_mut().zip(&kept.file_paths) {
        let name = names.get(usize::try_from(*place).ok()?)?;
        file.path = ace_results::AlertPath::new(name.clone()).ok()?;
    }
    Some(envelope)
}

/// What a lookup or a keep did, for the module's metrics event (`crate::metrics`): ace3's
/// per-(root, module) `cache_hit_count`, `cache_miss_count` and `cache_write_count_insert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    Hit,
    Miss,
    /// A result kept, with its size compressed.
    Kept {
        bytes: usize,
    },
}

/// Counts what a lookup or a keep did in the root's current pass, with how long a lookup took.
pub async fn count(
    tx: &mut Tx<'_>,
    root: uuid::Uuid,
    module: &str,
    activity: Activity,
    lookup: std::time::Duration,
) -> Result<(), DbError> {
    let (hits, misses, writes, bytes) = match activity {
        Activity::Hit => (1, 0, 0, 0),
        Activity::Miss => (0, 1, 0, 0),
        Activity::Kept { bytes } => (0, 0, 1, i64::try_from(bytes).unwrap_or(i64::MAX)),
    };
    let seconds = if matches!(activity, Activity::Kept { .. }) {
        0.0
    } else {
        lookup.as_secs_f64()
    };
    sqlx::query!(
        "INSERT INTO cache.activity
             (root_id, pass, module, hits, misses, writes, write_bytes, lookup_seconds,
              lookup_max_seconds)
         SELECT id, pass, $2, $3, $4, $5, $6, $7, $7 FROM analysis.roots WHERE id = $1
         ON CONFLICT (root_id, pass, module) DO UPDATE SET
             hits = cache.activity.hits + EXCLUDED.hits,
             misses = cache.activity.misses + EXCLUDED.misses,
             writes = cache.activity.writes + EXCLUDED.writes,
             write_bytes = cache.activity.write_bytes + EXCLUDED.write_bytes,
             lookup_seconds = cache.activity.lookup_seconds + EXCLUDED.lookup_seconds,
             lookup_max_seconds = GREATEST(cache.activity.lookup_max_seconds,
                                           EXCLUDED.lookup_max_seconds)",
        root,
        module,
        hits,
        misses,
        writes,
        bytes,
        seconds,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// How many days past today's are made ahead.
pub const DAYS_AHEAD: i64 = 3;

/// What one run of the partitions' maintenance did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Maintenance {
    pub dropped: Vec<String>,
    pub created: Vec<String>,
    /// What needs attention: a catchall holding rows of a day, or a table busy past the lock timeout.
    pub problems: Vec<String>,
}

/// A day's partition name.
pub fn partition_name(day: NaiveDate) -> String {
    format!("results_p{}", day.format("%Y%m%d"))
}

fn day_of_name(name: &str) -> Option<NaiveDate> {
    let digits = name.strip_prefix("results_p")?;
    (digits.len() == 8 && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| NaiveDate::parse_from_str(digits, "%Y%m%d").ok())
        .flatten()
}

/// Drops each day `retention_days` after it ends and makes the days from today to `DAYS_AHEAD`
/// ahead, at `now`, as ace3's `ace partitions maintain` keeps its cache's
/// (`ace3/docs/ANALYSIS_CACHING.md` §A8). With `dry_run`, says what it would do and changes nothing.
pub async fn maintain(
    db: &Db,
    settings: &CacheSettings,
    now: DateTime<Utc>,
    dry_run: bool,
) -> Result<Maintenance, DbError> {
    let mut done = Maintenance::default();
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_inherits i
         JOIN pg_class c ON c.oid = i.inhrelid
         WHERE i.inhparent = to_regclass('cache.results')
         ORDER BY c.relname",
    )
    .fetch_all(db.pool())
    .await?;
    let today = now.date_naive();
    let cutoff = now.naive_utc() - ChronoDuration::days(i64::from(settings.retention_days));
    for name in &existing {
        let Some(day) = day_of_name(name) else {
            continue;
        };
        let end = midnight(day) + ChronoDuration::days(1);
        if end > cutoff {
            continue;
        }
        if !dry_run && let Err(problem) = ddl(db, format!("DROP TABLE cache.{name}")).await? {
            done.problems.push(format!("{name}: {problem}"));
            continue;
        }
        done.dropped.push(name.clone());
    }
    for ahead in 0..=DAYS_AHEAD {
        let day = today + ChronoDuration::days(ahead);
        let name = partition_name(day);
        if existing.contains(&name) {
            continue;
        }
        let (start, end) = (midnight(day), midnight(day) + ChronoDuration::days(1));
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM cache.results_p_catchall
                            WHERE created_at >= $1 AND created_at < $2)",
        )
        .bind(start.and_utc())
        .bind(end.and_utc())
        .fetch_one(db.pool())
        .await?;
        if held {
            done.problems.push(format!(
                "results_p_catchall holds rows of the day {name} would hold, so it isn't made; they \
                 go when the catchall's rows have all expired and it is emptied by hand"
            ));
        } else if dry_run {
            done.created.push(name);
        } else {
            let statement = format!(
                "CREATE TABLE cache.{name} PARTITION OF cache.results \
                 FOR VALUES FROM ('{start}+00') TO ('{end}+00')"
            );
            match ddl(db, statement).await? {
                Ok(()) => done.created.push(name),
                Err(problem) => done.problems.push(format!("{name}: {problem}")),
            }
        }
    }
    Ok(done)
}

fn midnight(day: NaiveDate) -> NaiveDateTime {
    day.and_hms_opt(0, 0, 0).expect("midnight")
}

/// One DDL statement with a short lock timeout, as the email archive's maintenance runs each. Its
/// names are made from a date, never input.
async fn ddl(db: &Db, statement: String) -> Result<Result<(), String>, DbError> {
    let mut tx = db.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '5s'")
        .execute(tx.conn())
        .await?;
    match sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(tx.conn())
        .await
    {
        Ok(_) => {
            tx.commit().await?;
            Ok(Ok(()))
        }
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("55P03") => {
            Ok(Err("table busy, will try again next run".to_owned()))
        }
        Err(sqlx::Error::Database(e)) => Ok(Err(e.message().to_owned())),
        Err(e) => Err(e.into()),
    }
}

/// Advisory lock serializing concurrent `Db::migrate` calls while building and attaching
/// `cache.results` child partition indexes.
const CACHE_INDEX_ATTACH_LOCK: i64 = 0x0ace_cace_0109;

#[derive(Debug, Clone, Copy)]
struct IndexAttachTimeouts {
    /// Bound on opening the dedicated non-pooled Postgres connection (matches `DbConfig::acquire_timeout`).
    connect: Duration,
    /// Bound on session `SET`/`RESET` control statements.
    control: Duration,
    /// Bound on `invalid_parent_indexes` over the pooled connection (above the 60s pooled timeout).
    check: Duration,
    /// Session `statement_timeout` for `pg_advisory_lock`, catalog reads, and DDL.
    statement_timeout_sql: &'static str,
    /// Client-side bound slightly above `statement_timeout_sql` so a stalled socket cannot hang startup.
    statement_wait: Duration,
    /// Session `lock_timeout` for `CREATE`/`DROP INDEX CONCURRENTLY`.
    concurrent_lock_timeout_sql: &'static str,
    /// Session `lock_timeout` for `ALTER INDEX ... ATTACH PARTITION`.
    attach_lock_timeout_sql: &'static str,
    /// Bound on teardown (`RESET`, `pg_advisory_unlock`, `conn.close()`).
    teardown: Duration,
}

const DEFAULT_INDEX_ATTACH_TIMEOUTS: IndexAttachTimeouts = IndexAttachTimeouts {
    connect: Duration::from_secs(10),
    control: Duration::from_secs(5),
    check: Duration::from_secs(65),
    statement_timeout_sql: "SET statement_timeout = '10min'",
    statement_wait: Duration::from_secs(10 * 60 + 30),
    concurrent_lock_timeout_sql: "SET lock_timeout = '30s'",
    attach_lock_timeout_sql: "SET lock_timeout = '5s'",
    teardown: Duration::from_secs(5),
};

enum IndexStepError {
    Db(DbError),
    TimedOut { step: &'static str, bound: Duration },
}

fn index_timeout_error(step: &'static str, bound: Duration) -> DbError {
    DbError::Sqlx(sqlx::Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!("{step} timed out after {bound:?}"),
    )))
}

async fn bound_index_sql<T>(
    step: &'static str,
    bound: Duration,
    fut: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, IndexStepError> {
    match tokio::time::timeout(bound, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(IndexStepError::Db(DbError::Sqlx(err))),
        Err(_) => Err(IndexStepError::TimedOut { step, bound }),
    }
}

struct PartitionIndexSpec {
    parent: &'static str,
    suffix: &'static str,
    definition: &'static str,
}

const RESULTS_INDEXES: &[PartitionIndexSpec] = &[
    PartitionIndexSpec {
        parent: "results_created_id_idx",
        suffix: "created_id_idx",
        definition: "(created_at DESC, id DESC)",
    },
    PartitionIndexSpec {
        parent: "results_module_expires_idx",
        suffix: "module_expires_idx",
        definition: "(module, expires_at DESC, created_at DESC, id DESC)",
    },
    PartitionIndexSpec {
        parent: "results_observable_expires_idx",
        suffix: "observable_expires_idx",
        definition: "(observable_type, analysis.value_hash(observable_value), expires_at DESC)",
    },
    PartitionIndexSpec {
        parent: "results_id_idx",
        suffix: "id_idx",
        definition: "(id)",
    },
];

async fn invalid_parent_indexes(conn: &mut PgConnection) -> Result<Vec<String>, DbError> {
    let parents: Vec<&str> = RESULTS_INDEXES.iter().map(|spec| spec.parent).collect();
    let names = sqlx::query_scalar!(
        r#"SELECT c.relname::text AS "name!"
           FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'cache'
             AND c.relname = ANY($1)
             AND NOT i.indisvalid
           ORDER BY c.relname"#,
        &parents as &[&str],
    )
    .fetch_all(&mut *conn)
    .await?;
    Ok(names)
}

fn valid_pg_ident(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

async fn attach_one_partition_index(
    conn: &mut PgConnection,
    spec: &PartitionIndexSpec,
    partition: &str,
    child_idx: &str,
    existing_valid: Option<bool>,
    timeouts: &IndexAttachTimeouts,
) -> Result<(), IndexStepError> {
    if existing_valid != Some(true) {
        bound_index_sql(
            "setting concurrent index lock_timeout",
            timeouts.control,
            sqlx::query(timeouts.concurrent_lock_timeout_sql).execute(&mut *conn),
        )
        .await?;
    }

    let needs_create = match existing_valid {
        Some(true) => false,
        Some(false) => {
            tracing::warn!(
                parent = spec.parent,
                partition,
                index = child_idx,
                "dropping invalid analysis cache partition index before rebuilding"
            );
            // PostgreSQL requires DROP INDEX CONCURRENTLY as a single non-transactional statement.
            bound_index_sql(
                "dropping invalid analysis cache partition index",
                timeouts.statement_wait,
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    r#"DROP INDEX CONCURRENTLY IF EXISTS cache."{child_idx}""#
                )))
                .execute(&mut *conn),
            )
            .await?;
            true
        }
        None => true,
    };

    if needs_create {
        // PostgreSQL does not support CREATE INDEX CONCURRENTLY on partitioned parents, so each
        // pre-existing child partition builds its index concurrently one at a time.
        bound_index_sql(
            "creating analysis cache partition index concurrently",
            timeouts.statement_wait,
            sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"CREATE INDEX CONCURRENTLY IF NOT EXISTS "{child_idx}" ON cache."{partition}" {}"#,
                spec.definition
            )))
            .execute(&mut *conn),
        )
        .await?;
    }

    bound_index_sql(
        "setting attach partition lock_timeout",
        timeouts.control,
        sqlx::query(timeouts.attach_lock_timeout_sql).execute(&mut *conn),
    )
    .await?;

    // Attaches the freshly built child index to the ON ONLY parent index.
    bound_index_sql(
        "attaching analysis cache partition index",
        timeouts.statement_wait,
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"ALTER INDEX cache."{}" ATTACH PARTITION cache."{child_idx}""#,
            spec.parent
        )))
        .execute(&mut *conn),
    )
    .await?;
    Ok(())
}

async fn attach_missing_partition_indexes(
    conn: &mut PgConnection,
    timeouts: &IndexAttachTimeouts,
) -> Result<(), IndexStepError> {
    let parents: Vec<&str> = RESULTS_INDEXES.iter().map(|spec| spec.parent).collect();
    let missing = bound_index_sql(
        "listing missing analysis cache partition indexes",
        timeouts.statement_wait,
        sqlx::query!(
            r#"SELECT p.relname::text AS "parent!", c.relname::text AS "partition!"
               FROM pg_catalog.pg_class p
               JOIN pg_catalog.pg_namespace pn ON pn.oid = p.relnamespace
               JOIN pg_catalog.pg_index pi ON pi.indexrelid = p.oid
               CROSS JOIN pg_catalog.pg_inherits i
               JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
               WHERE pn.nspname = 'cache'
                 AND p.relname = ANY($1)
                 AND NOT pi.indisvalid
                 AND i.inhparent = to_regclass('cache.results')
                 AND NOT EXISTS (
                     SELECT 1
                     FROM pg_catalog.pg_inherits ii
                     JOIN pg_catalog.pg_index idx ON idx.indexrelid = ii.inhrelid
                     WHERE ii.inhparent = p.oid
                       AND idx.indrelid = c.oid
                 )
               ORDER BY p.relname, c.relname"#,
            &parents as &[&str],
        )
        .fetch_all(&mut *conn),
    )
    .await?;
    if missing.is_empty() {
        tracing::info!("analysis cache partition indexes already attached");
        return Ok(());
    }

    let mut work: Vec<(&PartitionIndexSpec, String, String)> = Vec::with_capacity(missing.len());
    for row in missing {
        if !valid_pg_ident(&row.partition) {
            return Err(IndexStepError::Db(DbError::Decode(format!(
                "unexpected cache.results partition name {:?}",
                row.partition
            ))));
        }
        let Some(spec) = RESULTS_INDEXES
            .iter()
            .find(|spec| spec.parent == row.parent)
        else {
            continue;
        };
        let child_idx = format!("{}_{}", row.partition, spec.suffix);
        work.push((spec, row.partition, child_idx));
    }

    let candidate_names: Vec<&str> = work.iter().map(|(_, _, idx)| idx.as_str()).collect();
    let existing_rows = bound_index_sql(
        "checking existing analysis cache partition indexes",
        timeouts.statement_wait,
        sqlx::query!(
            r#"SELECT ic.relname::text AS "name!", idx.indisvalid AS "indisvalid!"
               FROM pg_catalog.pg_index idx
               JOIN pg_catalog.pg_class ic ON ic.oid = idx.indexrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = ic.relnamespace
               WHERE n.nspname = 'cache' AND ic.relname = ANY($1)"#,
            &candidate_names as &[&str],
        )
        .fetch_all(&mut *conn),
    )
    .await?;
    let existing: BTreeMap<String, bool> = existing_rows
        .into_iter()
        .map(|row| (row.name, row.indisvalid))
        .collect();

    tracing::info!(
        count = work.len(),
        "attaching missing analysis cache partition indexes"
    );
    for (completed, (spec, partition, child_idx)) in work.iter().enumerate() {
        let existing_valid = existing.get(child_idx).copied();
        if let Err(error) =
            attach_one_partition_index(conn, spec, partition, child_idx, existing_valid, timeouts)
                .await
        {
            match &error {
                IndexStepError::Db(db_err) => tracing::error!(
                    parent = spec.parent,
                    partition,
                    index = child_idx,
                    completed,
                    total = work.len(),
                    "attaching analysis cache partition index failed: {db_err}"
                ),
                IndexStepError::TimedOut { step, bound } => tracing::error!(
                    parent = spec.parent,
                    partition,
                    index = child_idx,
                    completed,
                    total = work.len(),
                    step,
                    bound_secs = bound.as_secs(),
                    "attaching analysis cache partition index timed out"
                ),
            }
            return Err(error);
        }
    }
    tracing::info!(
        count = work.len(),
        "attached missing analysis cache partition indexes"
    );
    Ok(())
}

/// Builds and attaches any missing child partition indexes for `cache.results`'s `ON ONLY` parent
/// indexes outside a transaction via `CREATE INDEX CONCURRENTLY` + `ALTER INDEX ... ATTACH
/// PARTITION`. Runs on a dedicated non-pooled connection with bounded session timeouts and outer
/// `tokio::time::timeout` guards so a large partition build neither blocks live writes, hangs
/// startup, nor leaks timeout settings back into the pool.
pub(crate) async fn ensure_partition_indexes(db: &Db) -> Result<(), DbError> {
    ensure_partition_indexes_with(db, &DEFAULT_INDEX_ATTACH_TIMEOUTS).await
}

async fn ensure_partition_indexes_with(
    db: &Db,
    timeouts: &IndexAttachTimeouts,
) -> Result<(), DbError> {
    let invalid_parents = {
        // bounded by the pool's acquire timeout (`DbConfig::acquire_timeout`)
        let mut check = db.pool().acquire().await?;
        match tokio::time::timeout(timeouts.check, invalid_parent_indexes(&mut check)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(index_timeout_error(
                    "checking analysis cache parent indexes",
                    timeouts.check,
                ));
            }
        }
    };
    if invalid_parents.is_empty() {
        return Ok(());
    }

    tracing::info!(
        invalid_parents = ?invalid_parents,
        count = invalid_parents.len(),
        "waiting to attach missing analysis cache partition indexes"
    );

    let options = (*db.pool().connect_options()).clone();
    let mut conn =
        match tokio::time::timeout(timeouts.connect, PgConnection::connect_with(&options)).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => return Err(DbError::Sqlx(err)),
            Err(_) => {
                tracing::error!(
                    bound_secs = timeouts.connect.as_secs(),
                    "connecting to attach analysis cache partition indexes timed out"
                );
                return Err(index_timeout_error(
                    "connecting for analysis cache partition index attach",
                    timeouts.connect,
                ));
            }
        };

    let mut lock_acquired = false;
    let outcome: Result<(), IndexStepError> = async {
        // Raise statement_timeout before taking the advisory lock so a sibling replica waiting on
        // a >60s multi-partition build does not abort on the pool's 60s default.
        bound_index_sql(
            "setting partition index statement_timeout",
            timeouts.control,
            sqlx::query(timeouts.statement_timeout_sql).execute(&mut conn),
        )
        .await?;
        // Serializes concurrent startup replicas building partition indexes; bounded by Postgres's
        // session statement_timeout and the outer tokio timeout, and released on unlock or drop.
        bound_index_sql(
            "acquiring analysis cache partition index advisory lock",
            timeouts.statement_wait,
            sqlx::query("SELECT pg_advisory_lock($1)")
                .bind(CACHE_INDEX_ATTACH_LOCK)
                .execute(&mut conn),
        )
        .await?;
        lock_acquired = true;
        attach_missing_partition_indexes(&mut conn, timeouts).await
    }
    .await;

    match outcome {
        Err(IndexStepError::TimedOut { step, bound }) => {
            // A client-side timeout cancelled an in-flight query on `conn`, leaving the protocol
            // stream in an unknown state. Drop the dedicated connection directly so Postgres
            // closes the session and releases the advisory lock without writing to the stream.
            tracing::error!(
                step,
                bound_secs = bound.as_secs(),
                "analysis cache partition index attach timed out; dropping dedicated connection"
            );
            drop(conn);
            Err(index_timeout_error(step, bound))
        }
        Ok(()) => {
            let teardown = tokio::time::timeout(timeouts.teardown, async move {
                sqlx::query("RESET lock_timeout").execute(&mut conn).await?;
                sqlx::query("RESET statement_timeout")
                    .execute(&mut conn)
                    .await?;
                if lock_acquired {
                    sqlx::query("SELECT pg_advisory_unlock($1)")
                        .bind(CACHE_INDEX_ATTACH_LOCK)
                        .execute(&mut conn)
                        .await?;
                }
                conn.close().await?;
                Ok::<(), sqlx::Error>(())
            })
            .await;
            match teardown {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => {
                    tracing::warn!(
                        "closing dedicated analysis cache partition index connection failed: {err}"
                    );
                    Err(DbError::Sqlx(err))
                }
                Err(_) => {
                    tracing::warn!(
                        bound_secs = timeouts.teardown.as_secs(),
                        "closing dedicated analysis cache partition index connection timed out"
                    );
                    Err(index_timeout_error(
                        "closing analysis cache partition index connection",
                        timeouts.teardown,
                    ))
                }
            }
        }
        Err(IndexStepError::Db(err)) => {
            let teardown = tokio::time::timeout(timeouts.teardown, async move {
                sqlx::query("RESET lock_timeout").execute(&mut conn).await?;
                sqlx::query("RESET statement_timeout")
                    .execute(&mut conn)
                    .await?;
                if lock_acquired {
                    sqlx::query("SELECT pg_advisory_unlock($1)")
                        .bind(CACHE_INDEX_ATTACH_LOCK)
                        .execute(&mut conn)
                        .await?;
                }
                conn.close().await?;
                Ok::<(), sqlx::Error>(())
            })
            .await;
            match teardown {
                Ok(Ok(())) => {}
                Ok(Err(teardown_err)) => tracing::warn!(
                    "closing dedicated analysis cache partition index connection after error failed: {teardown_err}"
                ),
                Err(_) => tracing::warn!(
                    bound_secs = timeouts.teardown.as_secs(),
                    "closing dedicated analysis cache partition index connection after error timed out"
                ),
            }
            Err(err)
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The most active cache entries returned by one page of [`list_entries`].
pub const MAX_ENTRIES_PAGE: i64 = 200;

/// Default rows expired in one batch of [`invalidate_batch_in`].
pub const INVALIDATE_BATCH_SIZE: i64 = 1000;

/// Per-module view of the analysis cache: active entries, cumulative activity, and the pool's last
/// reported probe versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleStats {
    pub module: String,
    /// Rows with `expires_at > now()`.
    pub active_entries: i64,
    /// Approximate on-disk storage size of active envelopes (`pg_column_size(envelope)`).
    pub active_bytes: i64,
    /// Cumulative cache hits recorded in `cache.activity`.
    pub hits: i64,
    /// Cumulative cache misses recorded in `cache.activity`.
    pub misses: i64,
    /// Cumulative cache writes recorded in `cache.activity`.
    pub writes: i64,
    /// Cumulative compressed bytes written recorded in `cache.activity`.
    pub write_bytes: i64,
    /// Last probe versions reported by a pool for this module (`cache.probes`).
    pub probes: BTreeMap<String, String>,
    /// When `probes` were last updated, if ever.
    pub probes_reported_at: Option<DateTime<Utc>>,
}

/// One active row in `cache.results`, without its envelope payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: i64,
    /// Hex-encoded 32-byte cache key.
    pub key_hex: String,
    pub module: String,
    pub observable_type: String,
    pub observable_value: String,
    /// Approximate on-disk storage size of `envelope` (`pg_column_size(envelope)`).
    pub payload_bytes: i64,
    /// Number of files held by this cached result.
    pub file_count: i32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Keyset cursor for paging active entries newest-first (`(created_at DESC, id DESC)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryCursor {
    pub created_at: DateTime<Utc>,
    pub id: i64,
}

/// Filters for [`list_entries`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryFilter<'a> {
    pub module: Option<&'a str>,
    pub observable_type: Option<&'a str>,
    /// Case-insensitive substring matched against `observable_value`.
    pub observable_value: Option<&'a str>,
}

/// One keyset-paged slice of active `cache.results` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPage {
    pub entries: Vec<EntrySummary>,
    pub next_cursor: Option<EntryCursor>,
}

/// Which active entries in `cache.results` to expire (`expires_at = now()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidationScope {
    /// One cached row by its numeric `id`.
    Entry { id: i64 },
    /// Every active cached row for one `(module, observable_type, observable_value)` tuple.
    ModuleObservable {
        module: String,
        observable_type: String,
        observable_value: String,
    },
    /// Every active cached row for an `(observable_type, observable_value)` across all modules.
    Observable {
        observable_type: String,
        observable_value: String,
    },
    /// Every active cached row for one module/component.
    Module { module: String },
}

fn escape_ilike_contains(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    format!("%{escaped}%")
}

/// Active entry count and approximate envelope size for one module (`module_active_stats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleActiveStats {
    pub active_entries: i64,
    pub active_bytes: i64,
}

/// Active entry count and approximate envelope size for a single module, using
/// `results_module_expires_idx` instead of scanning every module and `cache.activity`.
pub async fn module_active_stats(
    conn: &mut PgConnection,
    module: &str,
) -> Result<ModuleActiveStats, DbError> {
    let row = sqlx::query!(
        r#"SELECT
               count(*) AS "active_entries!",
               COALESCE(sum(pg_column_size(envelope)), 0)::bigint AS "active_bytes!"
           FROM cache.results
           WHERE module = $1 AND expires_at > now()"#,
        module,
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(ModuleActiveStats {
        active_entries: row.active_entries,
        active_bytes: row.active_bytes,
    })
}

/// Per-module cache statistics, cumulative activity, and probe versions, ordered by module name.
pub async fn summary(conn: &mut PgConnection) -> Result<Vec<ModuleStats>, DbError> {
    let active = sqlx::query!(
        r#"SELECT
               module,
               count(*) AS "active_entries!",
               COALESCE(sum(pg_column_size(envelope)), 0)::bigint AS "active_bytes!"
           FROM cache.results
           WHERE expires_at > now()
           GROUP BY module
           ORDER BY module"#
    )
    .fetch_all(&mut *conn)
    .await?;

    let activity = sqlx::query!(
        r#"SELECT
               module,
               COALESCE(sum(hits), 0)::bigint AS "hits!",
               COALESCE(sum(misses), 0)::bigint AS "misses!",
               COALESCE(sum(writes), 0)::bigint AS "writes!",
               COALESCE(sum(write_bytes), 0)::bigint AS "write_bytes!"
           FROM cache.activity
           GROUP BY module
           ORDER BY module"#
    )
    .fetch_all(&mut *conn)
    .await?;

    let probes = sqlx::query!(
        r#"SELECT module, probes, reported_at
           FROM cache.probes
           ORDER BY module"#
    )
    .fetch_all(&mut *conn)
    .await?;

    let mut by_module: BTreeMap<String, ModuleStats> = BTreeMap::new();
    fn entry_for(map: &mut BTreeMap<String, ModuleStats>, module: String) -> &mut ModuleStats {
        map.entry(module.clone()).or_insert_with(|| ModuleStats {
            module,
            active_entries: 0,
            active_bytes: 0,
            hits: 0,
            misses: 0,
            writes: 0,
            write_bytes: 0,
            probes: BTreeMap::new(),
            probes_reported_at: None,
        })
    }

    for row in active {
        let stats = entry_for(&mut by_module, row.module);
        stats.active_entries = row.active_entries;
        stats.active_bytes = row.active_bytes;
    }
    for row in activity {
        let stats = entry_for(&mut by_module, row.module);
        stats.hits = row.hits;
        stats.misses = row.misses;
        stats.writes = row.writes;
        stats.write_bytes = row.write_bytes;
    }
    for row in probes {
        let parsed = match serde_json::from_value::<BTreeMap<String, String>>(row.probes) {
            Ok(map) => map,
            Err(e) => {
                tracing::warn!(module = %row.module, "stored cache probes didn't decode: {e}");
                BTreeMap::new()
            }
        };
        let stats = entry_for(&mut by_module, row.module);
        stats.probes = parsed;
        stats.probes_reported_at = Some(row.reported_at);
    }

    Ok(by_module.into_values().collect())
}

/// Active (`expires_at > now()`) cache entries matching `filter`, ordered newest-first
/// (`(created_at DESC, id DESC)`) with keyset pagination after `after`.
pub async fn list_entries(
    conn: &mut PgConnection,
    filter: &EntryFilter<'_>,
    after: Option<EntryCursor>,
    limit: i64,
) -> Result<EntryPage, DbError> {
    let limit = limit.clamp(1, MAX_ENTRIES_PAGE);
    let fetch = limit + 1;
    let module = filter.module.filter(|s| !s.is_empty());
    let observable_type = filter.observable_type.filter(|s| !s.is_empty());
    let value_pattern = filter
        .observable_value
        .filter(|s| !s.is_empty())
        .map(escape_ilike_contains);
    let (after_created_at, after_id) = match after {
        Some(cursor) => (Some(cursor.created_at), Some(cursor.id)),
        None => (None, None),
    };

    let mut rows = sqlx::query!(
        r#"SELECT
               id,
               key,
               module,
               observable_type,
               observable_value,
               pg_column_size(envelope)::bigint AS "payload_bytes!",
               COALESCE(cardinality(files), 0) AS "file_count!",
               created_at,
               expires_at
           FROM cache.results
           WHERE expires_at > now()
             AND ($1::text IS NULL OR module = $1)
             AND ($2::text IS NULL OR observable_type = $2)
             AND ($3::text IS NULL OR observable_value ILIKE $3 ESCAPE '\')
             AND ($4::timestamptz IS NULL OR (created_at <= $4 AND (created_at, id) < ($4, $5::bigint)))
           ORDER BY created_at DESC, id DESC
           LIMIT $6"#,
        module,
        observable_type,
        value_pattern,
        after_created_at,
        after_id,
        fetch,
    )
    .fetch_all(&mut *conn)
    .await?;

    let page_len = usize::try_from(limit).unwrap_or(usize::MAX);
    let has_more = rows.len() > page_len;
    if has_more {
        rows.truncate(page_len);
    }
    let next_cursor = has_more
        .then(|| {
            rows.last().map(|r| EntryCursor {
                created_at: r.created_at,
                id: r.id,
            })
        })
        .flatten();
    let entries = rows
        .into_iter()
        .map(|row| EntrySummary {
            id: row.id,
            key_hex: hex(&row.key),
            module: row.module,
            observable_type: row.observable_type,
            observable_value: row.observable_value,
            payload_bytes: row.payload_bytes,
            file_count: row.file_count,
            created_at: row.created_at,
            expires_at: row.expires_at,
        })
        .collect();
    Ok(EntryPage {
        entries,
        next_cursor,
    })
}

/// Expires up to `batch_size` active (`expires_at > now()`) rows matching `scope` by setting
/// `expires_at = now()`, leaving `store.holds` and daily partitions intact. Returns how many rows
/// were expired; fewer than `batch_size` means no active rows remain for `scope`.
pub async fn invalidate_batch_in(
    tx: &mut Tx<'_>,
    scope: &InvalidationScope,
    batch_size: i64,
) -> Result<u64, DbError> {
    let limit = batch_size.clamp(1, INVALIDATE_BATCH_SIZE);
    let affected = match scope {
        InvalidationScope::Entry { id } => sqlx::query!(
            r#"WITH batch AS (
                       SELECT key, created_at, id
                       FROM cache.results
                       WHERE id = $1 AND expires_at > now()
                       ORDER BY created_at DESC, id DESC
                       LIMIT $2
                       FOR UPDATE
                   )
                   UPDATE cache.results r
                   SET expires_at = now()
                   FROM batch
                   WHERE r.key = batch.key
                     AND r.created_at = batch.created_at
                     AND r.id = batch.id"#,
            id,
            limit,
        )
        .execute(tx.conn())
        .await?
        .rows_affected(),
        InvalidationScope::ModuleObservable {
            module,
            observable_type,
            observable_value,
        } => sqlx::query!(
            r#"WITH batch AS (
                       SELECT key, created_at, id
                       FROM cache.results
                       WHERE module = $1
                         AND observable_type = $2
                         AND analysis.value_hash(observable_value) = analysis.value_hash($3)
                         AND observable_value = $3
                         AND expires_at > now()
                       ORDER BY expires_at DESC, created_at DESC, id DESC
                       LIMIT $4
                       FOR UPDATE
                   )
                   UPDATE cache.results r
                   SET expires_at = now()
                   FROM batch
                   WHERE r.key = batch.key
                     AND r.created_at = batch.created_at
                     AND r.id = batch.id"#,
            module,
            observable_type,
            observable_value,
            limit,
        )
        .execute(tx.conn())
        .await?
        .rows_affected(),
        InvalidationScope::Observable {
            observable_type,
            observable_value,
        } => sqlx::query!(
            r#"WITH batch AS (
                       SELECT key, created_at, id
                       FROM cache.results
                       WHERE observable_type = $1
                         AND analysis.value_hash(observable_value) = analysis.value_hash($2)
                         AND observable_value = $2
                         AND expires_at > now()
                       ORDER BY expires_at DESC, created_at DESC, id DESC
                       LIMIT $3
                       FOR UPDATE
                   )
                   UPDATE cache.results r
                   SET expires_at = now()
                   FROM batch
                   WHERE r.key = batch.key
                     AND r.created_at = batch.created_at
                     AND r.id = batch.id"#,
            observable_type,
            observable_value,
            limit,
        )
        .execute(tx.conn())
        .await?
        .rows_affected(),
        InvalidationScope::Module { module } => sqlx::query!(
            r#"WITH batch AS (
                       SELECT key, created_at, id
                       FROM cache.results
                       WHERE module = $1 AND expires_at > now()
                       ORDER BY expires_at DESC, created_at DESC, id DESC
                       LIMIT $2
                       FOR UPDATE
                   )
                   UPDATE cache.results r
                   SET expires_at = now()
                   FROM batch
                   WHERE r.key = batch.key
                     AND r.created_at = batch.created_at
                     AND r.id = batch.id"#,
            module,
            limit,
        )
        .execute(tx.conn())
        .await?
        .rows_affected(),
    };
    Ok(affected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestDb;

    #[test]
    fn a_day_is_named_by_its_date() {
        let day = NaiveDate::from_ymd_opt(2026, 11, 18).expect("a day");
        assert_eq!(partition_name(day), "results_p20261118");
        assert_eq!(day_of_name("results_p20261118"), Some(day));
        assert_eq!(day_of_name("results_p_catchall"), None);
        assert_eq!(day_of_name("results_p2026111"), None);
    }

    async fn reset_on_only_parent_indexes(db: &Db) -> String {
        let now = Utc::now();
        let setup = maintain(db, &CacheSettings::default(), now, false)
            .await
            .expect("maintain");
        assert!(setup.problems.is_empty(), "{:?}", setup.problems);
        sqlx::query(
            "DROP INDEX cache.results_created_id_idx,
                        cache.results_module_expires_idx,
                        cache.results_observable_expires_idx,
                        cache.results_id_idx",
        )
        .execute(db.pool())
        .await
        .expect("drop parent indexes");
        sqlx::raw_sql(include_str!("../migrations/0109_analysis_cache_index.sql"))
            .execute(db.pool())
            .await
            .expect("recreate ON ONLY parent indexes");
        partition_name(now.date_naive())
    }

    /// R2-1: `SET statement_timeout` runs before `pg_advisory_lock`, and a client-side timeout on
    /// `pg_advisory_lock` returns `TimedOut` and drops the dedicated connection cleanly.
    #[tokio::test]
    async fn ensure_partition_indexes_bounds_advisory_lock_statement_and_client_timeouts() {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let _today = reset_on_only_parent_indexes(db).await;

        let options = (*db.pool().connect_options()).clone();
        let mut holder = PgConnection::connect_with(&options)
            .await
            .expect("lock holder connect");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(CACHE_INDEX_ATTACH_LOCK)
            .execute(&mut holder)
            .await
            .expect("hold advisory lock");

        // Subtest A: session statement_timeout applies to pg_advisory_lock (57014).
        let stmt_timeouts = IndexAttachTimeouts {
            statement_timeout_sql: "SET statement_timeout = '50ms'",
            statement_wait: Duration::from_secs(30),
            ..DEFAULT_INDEX_ATTACH_TIMEOUTS
        };
        let err = ensure_partition_indexes_with(db, &stmt_timeouts)
            .await
            .expect_err("statement_timeout must cancel advisory lock wait");
        match err {
            DbError::Sqlx(sqlx::Error::Database(ref db_err)) => {
                assert_eq!(
                    db_err.code().as_deref(),
                    Some("57014"),
                    "expected query_canceled (57014), got {db_err:?}"
                );
            }
            other => panic!("expected Postgres 57014 error, got {other:?}"),
        }

        // Subtest B: client-side tokio timeout fires and drops conn without touching it.
        let client_timeouts = IndexAttachTimeouts {
            statement_timeout_sql: "SET statement_timeout = '10min'",
            statement_wait: Duration::from_millis(50),
            ..DEFAULT_INDEX_ATTACH_TIMEOUTS
        };
        let logs = ace_testkit::LogCapture::this_thread();
        let err = ensure_partition_indexes_with(db, &client_timeouts)
            .await
            .expect_err("client-side timeout must abort advisory lock wait");
        match err {
            DbError::Sqlx(sqlx::Error::Io(ref io_err)) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::TimedOut, "{io_err:?}");
            }
            other => panic!("expected IO TimedOut error, got {other:?}"),
        }
        let log_text = logs.text();
        assert!(
            log_text.lines().any(|line| {
                line.contains("ERROR")
                    && line.contains("analysis cache partition index attach timed out")
            }),
            "expected ERROR log on client timeout, got:\n{log_text}"
        );

        // Once the holder releases the lock, normal migration completes cleanly.
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(CACHE_INDEX_ATTACH_LOCK)
            .execute(&mut holder)
            .await
            .expect("unlock advisory lock");
        holder.close().await.expect("close holder");
        db.migrate().await.expect("migrate succeeds after unlock");
    }

    /// R2-1 & R2-3: `lock_timeout` bounds both `CREATE INDEX CONCURRENTLY` and `ALTER INDEX ...
    /// ATTACH PARTITION`, and a mid-way failure logs ERROR with parent, partition, index,
    /// completed, and total fields.
    #[tokio::test]
    async fn ensure_partition_indexes_applies_lock_timeout_and_logs_failing_partition() {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let today = reset_on_only_parent_indexes(db).await;

        let short_locks = IndexAttachTimeouts {
            concurrent_lock_timeout_sql: "SET lock_timeout = '50ms'",
            attach_lock_timeout_sql: "SET lock_timeout = '50ms'",
            ..DEFAULT_INDEX_ATTACH_TIMEOUTS
        };

        // Block CREATE INDEX CONCURRENTLY on today's partition via ACCESS EXCLUSIVE.
        {
            let mut lock_tx = db.begin().await.expect("begin lock tx");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"LOCK TABLE cache."{today}" IN ACCESS EXCLUSIVE MODE"#
            )))
            .execute(lock_tx.conn())
            .await
            .expect("lock partition");

            let logs = ace_testkit::LogCapture::this_thread();
            let err = ensure_partition_indexes_with(db, &short_locks)
                .await
                .expect_err("lock_timeout must abort blocked CREATE INDEX CONCURRENTLY");
            match err {
                DbError::Sqlx(sqlx::Error::Database(ref db_err)) => {
                    assert_eq!(
                        db_err.code().as_deref(),
                        Some("55P03"),
                        "expected lock_not_available (55P03), got {db_err:?}"
                    );
                }
                other => panic!("expected Postgres 55P03 error, got {other:?}"),
            }
            let log_text = logs.text();
            let expected_idx = format!("{today}_created_id_idx");
            assert!(
                log_text.lines().any(|line| {
                    line.contains("ERROR")
                        && line.contains("attaching analysis cache partition index failed")
                        && line.contains("parent=\"results_created_id_idx\"")
                        && line.contains(&format!("partition=\"{today}\""))
                        && line.contains(&format!("index=\"{expected_idx}\""))
                        && line.contains("completed=")
                        && line.contains("total=")
                }),
                "expected structured ERROR log on blocked build, got:\n{log_text}"
            );
        }

        // Now pre-create a valid unattached child index so attach_one_partition_index takes the
        // Some(true) branch directly to ALTER INDEX ... ATTACH PARTITION, and verify lock_timeout
        // bounds ATTACH PARTITION too.
        let valid_child = format!("{today}_created_id_idx");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"CREATE INDEX CONCURRENTLY "{valid_child}" ON cache."{today}" (created_at DESC, id DESC)"#
        )))
        .execute(db.pool())
        .await
        .expect("create valid child");

        {
            let mut lock_tx = db.begin().await.expect("begin lock tx 2");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                r#"LOCK TABLE cache."{today}" IN ACCESS EXCLUSIVE MODE"#
            )))
            .execute(lock_tx.conn())
            .await
            .expect("lock partition 2");

            let logs = ace_testkit::LogCapture::this_thread();
            let err = ensure_partition_indexes_with(db, &short_locks)
                .await
                .expect_err("lock_timeout must abort blocked ATTACH PARTITION");
            match err {
                DbError::Sqlx(sqlx::Error::Database(ref db_err)) => {
                    assert_eq!(
                        db_err.code().as_deref(),
                        Some("55P03"),
                        "expected lock_not_available (55P03), got {db_err:?}"
                    );
                }
                other => panic!("expected Postgres 55P03 error, got {other:?}"),
            }
            let log_text = logs.text();
            assert!(
                log_text.lines().any(|line| {
                    line.contains("ERROR")
                        && line.contains("attaching analysis cache partition index failed")
                        && line.contains("parent=\"results_created_id_idx\"")
                        && line.contains(&format!("partition=\"{today}\""))
                        && line.contains(&format!("index=\"{valid_child}\""))
                }),
                "expected structured ERROR log on blocked attach, got:\n{log_text}"
            );
        }

        // Recovery succeeds once no conflicting lock is held.
        db.migrate().await.expect("migrate recovers");
    }
}
