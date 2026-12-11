//! The bucket with its index: pools, holds and retention, carried over from ace3's CAS
//! (`docs/CAS.md` and the `cas:` section of `etc/saq.default.yaml`).
//!
//! `ace_store::Store` moves bytes; this module decides what exists. A pool names a retention
//! mode. In a `held` pool an object lives while something holds it, plus the pool's grace
//! period after the last hold went; a `permanent` pool keeps everything. GC deletes what no
//! longer qualifies, in batches in key order with a pause between them, and never lists the
//! bucket. ace3's weekly orphan sweep and verify come with the scheduler (PLAN.md 6.7): `orphans`
//! is the one operation that lists the bucket, for bytes a put uploaded before its transaction
//! failed to commit, and `verify` re-hashes a sample.
//!
//! A put is one transaction, as in ace3: for bytes already present it locks the object's row
//! `FOR KEY SHARE`, checks that the bucket has them, and takes the hold without writing
//! `last_held_at`; only a first upload inserts the row and holds its exclusive insert lock until
//! commit. Concurrent holds and releases (`FOR NO KEY UPDATE` on `last_held_at`) don't conflict
//! with `FOR KEY SHARE`, so holders of the same bytes don't wait on each other and need no lock
//! order against roots. GC and purge claims lock the object's row `FOR UPDATE` before moving it
//! to `deleting`, serializing against in-flight holds. A put that finds the object `deleting`
//! waits for GC to finish and puts it again.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use ace_results::Sha256;
use ace_store::{CachedFile, Spooled, Store, StoreError};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::db::{Db, DbError, Isolation, Tx};

/// How long a pool keeps an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    /// While a hold is live, and for `grace` after the last one went.
    Held { grace: Duration },
    /// Always. Nothing in this module deletes from it.
    Permanent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolConfig {
    pub retention: Retention,
}

/// The bucket's settings: ace3's `cas:` values, without the ones for backends, encryption and
/// the `ttl` mode, which aren't carried over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketSettings {
    /// Rows per GC transaction.
    pub gc_batch_size: i64,
    pub gc_batch_pause: Duration,
    /// How long a put waits for GC to finish deleting the object it wants to put again.
    pub put_deleting_wait: Duration,
    /// How old bytes with no index row must be before the orphan sweep removes them, so a put
    /// still in its transaction is never taken for one: ace3's `orphan_grace_seconds`.
    pub orphan_grace: Duration,
    /// Objects per pool one verify re-hashes: ace3's `verify_sample_size`.
    pub verify_sample: i64,
    pub pools: BTreeMap<String, PoolConfig>,
}

/// ace3's `default_grace_seconds`.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(86_400);

impl Default for BucketSettings {
    /// ace3's defaults. `svs_samples` keeps its retention, `alert_files`, the pool CAS.md plans
    /// for alert files, holds each file for the roots it is in and the QA matches it is in
    /// (PLAN.md 2.27), and `yara_rulesets` keeps every ruleset the core built (2.25). ace3's
    /// `yara_qa` pool isn't carried over: a QA match holds the file where it already is.
    /// `email_archive` holds each archived email, sealed, while its archive rows last (7.5 batch 9),
    /// where ace3 keeps it on its node's disk.
    fn default() -> Self {
        let held = PoolConfig {
            retention: Retention::Held {
                grace: DEFAULT_GRACE,
            },
        };
        BucketSettings {
            gc_batch_size: 500,
            gc_batch_pause: Duration::from_millis(500),
            put_deleting_wait: Duration::from_secs(30),
            orphan_grace: Duration::from_secs(86_400),
            verify_sample: 1000,
            pools: [
                (ALERT_FILES.to_owned(), held),
                (
                    crate::rulesets::RULESETS.to_owned(),
                    PoolConfig {
                        retention: Retention::Permanent,
                    },
                ),
                ("svs_samples".to_owned(), held),
                (crate::email_archive::EMAIL_ARCHIVE.to_owned(), held),
            ]
            .into(),
        }
    }
}

impl BucketSettings {
    pub fn with_pool(mut self, name: impl Into<String>, config: PoolConfig) -> Self {
        self.pools.insert(name.into(), config);
        self
    }
}

/// The pool for the files in alerts.
pub const ALERT_FILES: &str = "alert_files";

/// The kind of the hold a root keeps on each of its files (`Hold::root`).
pub const ROOT_HOLD: &str = "root";

/// Something that keeps an object, such as a root its file is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub kind: String,
    pub id: String,
    /// None holds until released.
    pub expires_at: Option<DateTime<Utc>>,
}

impl Hold {
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Hold {
            kind: kind.into(),
            id: id.into(),
            expires_at: None,
        }
    }

    /// The hold a root keeps on each of its files.
    pub fn root(root: Uuid) -> Self {
        Hold::new(ROOT_HOLD, root.to_string())
    }

    pub fn until(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }
}

/// An object's index row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    pub pool: String,
    pub sha256: Sha256,
    pub size: u64,
    pub created_at: DateTime<Utc>,
    pub last_held_at: DateTime<Utc>,
}

/// What a put did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Put {
    pub object: ObjectInfo,
    /// False when the bucket already had the bytes.
    pub uploaded: bool,
}

/// What a GC run of one pool did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct GcStats {
    /// Objects deleted, including ones an earlier run left `deleting`.
    pub deleted: u64,
    /// Expired hold rows removed.
    pub holds_pruned: u64,
}

/// What an orphan sweep of one pool did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct OrphanStats {
    /// Keys listed under the pool.
    pub scanned: u64,
    /// Keys with no index row, deleted or not.
    pub orphaned: u64,
    /// Orphans younger than the grace, left for a later sweep.
    pub within_grace: u64,
    pub deleted: u64,
    pub bytes_reclaimed: u64,
    /// Keys the bucket's naming doesn't make, left as they are.
    pub unrecognized: u64,
}

/// What a verify of one pool found.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct VerifyStats {
    pub checked: u64,
    /// Intact, with `verified_at` recorded.
    pub verified: u64,
    /// Deleted by GC since the sample was taken.
    pub removed: u64,
    /// In the index and not in the bucket.
    pub missing: Vec<Sha256>,
    /// In the bucket with bytes that hash to something else.
    pub corrupt: Vec<Sha256>,
}

impl VerifyStats {
    /// True when an object was missing or corrupt.
    pub fn failed(&self) -> bool {
        !self.missing.is_empty() || !self.corrupt.is_empty()
    }
}

/// The sha256 a pool's key names: `<pool>/<sha[0..2]>/<sha[2..4]>/<sha>`, as `Store::key` makes it.
fn sha256_of_key(pool: &str, key: &str) -> Option<Sha256> {
    let sha256: Sha256 = key.rsplit('/').next()?.parse().ok()?;
    (Store::key(pool, &sha256).ok()? == key).then_some(sha256)
}

/// 32 random bytes, for the point a verify's sample starts at.
fn rand_bytes() -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes
}

#[derive(Debug, thiserror::Error)]
pub enum BucketError {
    #[error("no pool named {0:?} is configured")]
    UnknownPool(String),
    #[error("{pool}/{sha256} isn't in the bucket")]
    NotFound { pool: String, sha256: Sha256 },
    #[error("{pool}/{sha256} is being deleted; put it again instead of holding it")]
    Deleting { pool: String, sha256: Sha256 },
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for BucketError {
    fn from(error: sqlx::Error) -> Self {
        BucketError::Db(DbError::Sqlx(error))
    }
}

impl crate::db::Retryable for BucketError {
    fn is_retryable(&self) -> bool {
        matches!(self, BucketError::Db(error) if error.is_retryable())
    }
}

/// How many lock-or-insert turns `put_in` and `put_all_in` take to resolve concurrent first
/// uploads or a row deleted by GC between a lock miss and an insert.
const PUT_LOCK_RETRIES: usize = 8;

/// The bucket, its index and this node's cache.
#[derive(Debug, Clone)]
pub struct Bucket {
    db: Db,
    store: Store,
    settings: BucketSettings,
}

impl Bucket {
    pub fn new(db: Db, store: Store, settings: BucketSettings) -> Self {
        Bucket {
            db,
            store,
            settings,
        }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    fn pool(&self, pool: &str) -> Result<PoolConfig, BucketError> {
        self.settings
            .pools
            .get(pool)
            .copied()
            .ok_or_else(|| BucketError::UnknownPool(pool.to_owned()))
    }

    /// Puts `bytes` in `pool` and takes `hold` on them in the same step.
    pub async fn put_bytes(
        &self,
        pool: &str,
        bytes: &[u8],
        hold: Option<&Hold>,
    ) -> Result<Put, BucketError> {
        self.pool(pool)?;
        let spooled = self.store.spool_bytes(bytes).await?;
        self.put(pool, spooled, hold).await
    }

    /// Puts a copy of the file at `path` in `pool` and takes `hold` on it in the same step.
    pub async fn put_file(
        &self,
        pool: &str,
        path: &Path,
        hold: Option<&Hold>,
    ) -> Result<Put, BucketError> {
        self.pool(pool)?;
        let spooled = self.store.spool_file(path).await?;
        self.put(pool, spooled, hold).await
    }

    /// Downloads a file a worker uploaded for `task` and checks that its bytes match `sha256`.
    /// The upload stays until `remove_upload`, so a transaction that puts it can run again.
    /// Bytes that don't match their name are removed at once and never reach a pool.
    pub async fn fetch_upload(&self, task: i64, sha256: &Sha256) -> Result<Spooled, BucketError> {
        let key = Store::upload_key(task, sha256);
        let spooled = self.store.spool_key(&key, sha256).await;
        if let Err(StoreError::Integrity { .. }) = &spooled {
            self.store.delete_key(&key).await?;
        }
        Ok(spooled?)
    }

    /// Removes an upload once what it held is in a pool.
    pub async fn remove_upload(&self, task: i64, sha256: &Sha256) -> Result<(), BucketError> {
        Ok(self
            .store
            .delete_key(&Store::upload_key(task, sha256))
            .await?)
    }

    /// `fetch_upload` for a file an action collected (`Store::action_upload_key`).
    pub async fn fetch_action_upload(
        &self,
        action: i64,
        sha256: &Sha256,
    ) -> Result<Spooled, BucketError> {
        let key = Store::action_upload_key(action, sha256);
        let spooled = self.store.spool_key(&key, sha256).await;
        if let Err(StoreError::Integrity { .. }) = &spooled {
            self.store.delete_key(&key).await?;
        }
        Ok(spooled?)
    }

    /// `remove_upload` for a file an action collected.
    pub async fn remove_action_upload(
        &self,
        action: i64,
        sha256: &Sha256,
    ) -> Result<(), BucketError> {
        Ok(self
            .store
            .delete_key(&Store::action_upload_key(action, sha256))
            .await?)
    }

    /// Puts spooled bytes in `pool` and takes `hold` on them inside the caller's transaction:
    /// locks an existing row `FOR KEY SHARE` (or inserts a new row, keeping its exclusive insert
    /// lock until commit), uploads the bytes unless the bucket has them, and takes the hold. An
    /// object GC is deleting fails with `Deleting`; put it again later.
    pub async fn put_in(
        &self,
        tx: &mut Tx<'_>,
        pool: &str,
        spooled: &Spooled,
        hold: Option<&Hold>,
    ) -> Result<bool, BucketError> {
        self.pool(pool)?;
        let sha256 = spooled.sha256.to_hex();
        // A concurrent first upload can commit between our `FOR KEY SHARE` miss and our insert,
        // or GC can delete the row right after that commit; a few turns resolve either race.
        let mut locked = false;
        for _ in 0..PUT_LOCK_RETRIES {
            if let Some(state) = lock_row_shared(tx, pool, &sha256).await? {
                if state == ObjectState::Deleting {
                    return Err(BucketError::Deleting {
                        pool: pool.to_owned(),
                        sha256: spooled.sha256,
                    });
                }
                locked = true;
                break;
            }
            let rows = sqlx::query!(
                "INSERT INTO store.objects (pool, sha256, size) VALUES ($1, $2, $3)
                 ON CONFLICT (pool, sha256) DO NOTHING",
                pool,
                sha256,
                i64::try_from(spooled.size).unwrap_or(i64::MAX),
            )
            // bounded retry for one object, not a per-item loop
            .execute(tx.conn())
            .await?
            .rows_affected();
            if rows > 0 {
                // This transaction inserted the row, so it holds the exclusive insert lock until
                // commit and no concurrent caller sees the row until the upload below commits.
                locked = true;
                break;
            }
        }
        if !locked {
            return Err(BucketError::Deleting {
                pool: pool.to_owned(),
                sha256: spooled.sha256,
            });
        }
        // Under the shared lock (or uncommitted insert), GC's FOR UPDATE claim can't move the
        // object to `deleting` between the check and the hold.
        let uploaded = if self.store.exists(pool, &spooled.sha256).await? {
            false
        } else {
            self.store.upload(pool, spooled).await?;
            true
        };
        if let Some(hold) = hold {
            take_hold(tx, pool, &sha256, hold).await?;
        }
        Ok(uploaded)
    }

    /// Puts every spooled file in `spooled` into `pool` and takes `hold` on all of them inside
    /// the caller's transaction, deduplicated and ordered by ascending sha256: locks existing
    /// `store.objects` rows `FOR KEY SHARE` in one query, inserts missing rows in one `unnest`
    /// statement in ascending sha256 order (retrying concurrent inserts and rejecting any `deleting`
    /// object with `Deleting` before uploading or taking holds), uploads bytes missing from the
    /// bucket, and inserts all holds in one `take_holds` query. Returns how many distinct objects
    /// were uploaded.
    pub async fn put_all_in(
        &self,
        tx: &mut Tx<'_>,
        pool: &str,
        spooled: &[&Spooled],
        hold: Option<&Hold>,
    ) -> Result<usize, BucketError> {
        self.pool(pool)?;
        if spooled.is_empty() {
            return Ok(0);
        }
        let mut ordered: Vec<&Spooled> = spooled.to_vec();
        ordered.sort_unstable_by_key(|file| file.sha256);
        ordered.dedup_by(|a, b| a.sha256 == b.sha256);
        let hexes: Vec<String> = ordered.iter().map(|file| file.sha256.to_hex()).collect();

        // A concurrent first upload can commit between our `FOR KEY SHARE` miss and our batch
        // insert, or GC can delete a row right after that commit; a few turns resolve either race
        // for whichever digests still conflicted.
        let mut pending: Vec<usize> = (0..ordered.len()).collect();
        for _ in 0..PUT_LOCK_RETRIES {
            let pending_hexes: Vec<String> =
                pending.iter().map(|&idx| hexes[idx].clone()).collect();
            let rows = lock_rows_shared(tx, pool, &pending_hexes).await?;

            // Check every locked row before inserting missing ones so a `deleting` object fails
            // without inserting sibling rows or taking holds.
            let mut found = HashSet::with_capacity(rows.len());
            for (sha256_hex, state) in rows {
                if state == ObjectState::Deleting {
                    let sha256 = ordered
                        .iter()
                        .zip(&hexes)
                        .find_map(|(file, hex)| (*hex == sha256_hex).then_some(file.sha256))
                        .ok_or_else(|| {
                            DbError::Decode(format!(
                                "store.objects returned unexpected sha256 {sha256_hex}"
                            ))
                        })?;
                    return Err(BucketError::Deleting {
                        pool: pool.to_owned(),
                        sha256,
                    });
                }
                found.insert(sha256_hex);
            }

            let missing: Vec<usize> = pending
                .into_iter()
                .filter(|&idx| !found.contains(&hexes[idx]))
                .collect();
            if missing.is_empty() {
                pending = Vec::new();
                break;
            }

            let insert_hexes: Vec<String> = missing.iter().map(|&idx| hexes[idx].clone()).collect();
            let insert_sizes: Vec<i64> = missing
                .iter()
                .map(|&idx| i64::try_from(ordered[idx].size).unwrap_or(i64::MAX))
                .collect();
            // Insert in ascending sha256 order so concurrent first uploads of overlapping batches
            // take primary-key insert locks in the same order and never deadlock.
            let inserted: HashSet<String> = sqlx::query_scalar!(
                "INSERT INTO store.objects (pool, sha256, size)
                 SELECT $1, t.sha256, t.size
                 FROM unnest($2::text[], $3::bigint[]) AS t(sha256, size)
                 ORDER BY t.sha256
                 ON CONFLICT (pool, sha256) DO NOTHING
                 RETURNING sha256",
                pool,
                &insert_hexes,
                &insert_sizes,
            )
            // bounded retry for concurrent insert or GC races, not a per-item loop
            .fetch_all(tx.conn())
            .await?
            .into_iter()
            .collect();

            pending = missing
                .into_iter()
                .filter(|&idx| !inserted.contains(&hexes[idx]))
                .collect();
            if pending.is_empty() {
                break;
            }
        }

        if let Some(&idx) = pending.first() {
            return Err(BucketError::Deleting {
                pool: pool.to_owned(),
                sha256: ordered[idx].sha256,
            });
        }

        // Under the shared locks (and uncommitted inserts), GC's FOR UPDATE claim can't move any
        // object in this batch to `deleting` between the existence check and the hold.
        let mut uploaded = 0;
        for file in &ordered {
            if !self.store.exists(pool, &file.sha256).await? {
                self.store.upload(pool, file).await?;
                uploaded += 1;
            }
        }
        if let Some(hold) = hold {
            take_holds(tx, pool, &hexes, hold).await?;
        }
        Ok(uploaded)
    }

    async fn put(
        &self,
        pool: &str,
        spooled: Spooled,
        hold: Option<&Hold>,
    ) -> Result<Put, BucketError> {
        let waited_since = Instant::now();
        loop {
            let spooled_ref = &spooled;
            let uploaded = match self
                .db
                .transaction(Isolation::ReadCommitted, |tx| {
                    Box::pin(async move { self.put_in(tx, pool, spooled_ref, hold).await })
                })
                .await
            {
                Ok(uploaded) => uploaded,
                Err(BucketError::Deleting { .. })
                    if waited_since.elapsed() < self.settings.put_deleting_wait =>
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let object =
                self.object(pool, &spooled.sha256)
                    .await?
                    .ok_or_else(|| BucketError::NotFound {
                        pool: pool.to_owned(),
                        sha256: spooled.sha256,
                    })?;
            // this node has the bytes already, so they go in its cache
            self.store.keep(pool, spooled).await?;
            return Ok(Put { object, uploaded });
        }
    }

    /// Takes a hold on an object that is already in the bucket, or renews its expiry.
    pub async fn hold(&self, pool: &str, sha256: &Sha256, hold: &Hold) -> Result<(), BucketError> {
        let mut tx = self.db.begin().await?;
        self.hold_in(&mut tx, pool, sha256, hold).await?;
        tx.commit().await?;
        Ok(())
    }

    /// `hold`, inside the caller's transaction. The object's row stays locked `FOR KEY SHARE`
    /// until it ends, so GC's `FOR UPDATE` claim can't take the object in between while concurrent
    /// holds and releases don't wait on it.
    pub async fn hold_in(
        &self,
        tx: &mut Tx<'_>,
        pool: &str,
        sha256: &Sha256,
        hold: &Hold,
    ) -> Result<(), BucketError> {
        self.pool(pool)?;
        let hex = sha256.to_hex();
        match lock_row_shared(tx, pool, &hex).await? {
            None => Err(BucketError::NotFound {
                pool: pool.to_owned(),
                sha256: *sha256,
            }),
            Some(ObjectState::Deleting) => Err(BucketError::Deleting {
                pool: pool.to_owned(),
                sha256: *sha256,
            }),
            Some(ObjectState::Present) => take_hold(tx, pool, &hex, hold).await,
        }
    }

    /// Takes `hold` on every object in `sha256s` inside the caller's transaction, locking their
    /// rows `FOR KEY SHARE` in ascending sha256 order and inserting the holds in one statement.
    /// Fails with `NotFound` or `Deleting` without taking any hold if any object is absent or
    /// being deleted.
    pub async fn hold_all_in(
        &self,
        tx: &mut Tx<'_>,
        pool: &str,
        sha256s: &[Sha256],
        hold: &Hold,
    ) -> Result<(), BucketError> {
        self.pool(pool)?;
        if sha256s.is_empty() {
            return Ok(());
        }
        let mut ordered: Vec<Sha256> = sha256s.to_vec();
        ordered.sort_unstable();
        ordered.dedup();
        let hexes: Vec<String> = ordered.iter().map(Sha256::to_hex).collect();
        let rows = lock_rows_shared(tx, pool, &hexes).await?;
        for (sha256, hex) in ordered.iter().zip(&hexes) {
            match rows.iter().find(|(row_hex, _)| row_hex == hex) {
                None => {
                    return Err(BucketError::NotFound {
                        pool: pool.to_owned(),
                        sha256: *sha256,
                    });
                }
                Some((_, ObjectState::Deleting)) => {
                    return Err(BucketError::Deleting {
                        pool: pool.to_owned(),
                        sha256: *sha256,
                    });
                }
                Some((_, ObjectState::Present)) => {}
            }
        }
        take_holds(tx, pool, &hexes, hold).await?;
        Ok(())
    }

    /// Releases a hold, which starts the object's grace period again. False when there was no
    /// such hold.
    pub async fn release(
        &self,
        pool: &str,
        sha256: &Sha256,
        hold: &Hold,
    ) -> Result<bool, BucketError> {
        let mut tx = self.db.begin().await?;
        let released = release_in(&mut tx, pool, sha256, hold).await?;
        tx.commit().await?;
        Ok(released)
    }

    /// The object's index row, if the pool has it.
    pub async fn object(
        &self,
        pool: &str,
        sha256: &Sha256,
    ) -> Result<Option<ObjectInfo>, BucketError> {
        let row = sqlx::query!(
            "SELECT size, created_at, last_held_at FROM store.objects
             WHERE pool = $1 AND sha256 = $2 AND state = 'present'",
            pool,
            sha256.to_hex(),
        )
        .fetch_optional(self.db.pool())
        .await?;
        Ok(row.map(|row| ObjectInfo {
            pool: pool.to_owned(),
            sha256: *sha256,
            size: u64::try_from(row.size).unwrap_or_default(),
            created_at: row.created_at,
            last_held_at: row.last_held_at,
        }))
    }

    /// The object's bytes, from this node's cache or from the bucket into it.
    pub async fn get(&self, pool: &str, sha256: &Sha256) -> Result<CachedFile, BucketError> {
        if self.object(pool, sha256).await?.is_none() {
            return Err(BucketError::NotFound {
                pool: pool.to_owned(),
                sha256: *sha256,
            });
        }
        Ok(self.store.get(pool, sha256).await?)
    }

    /// Deletes what the pool's retention no longer keeps. Finishes deletions an earlier run
    /// left halfway first, and prunes expired holds last, in batches in key order.
    pub async fn gc(&self, pool: &str) -> Result<GcStats, BucketError> {
        let grace = match self.pool(pool)?.retention {
            Retention::Permanent => return Ok(GcStats::default()),
            Retention::Held { grace } => grace.as_secs_f64(),
        };
        let batch = self.settings.gc_batch_size;
        let mut stats = GcStats::default();

        // objects an earlier run or a crash left halfway
        loop {
            let deleting = sqlx::query_scalar!(
                "SELECT sha256 FROM store.objects WHERE pool = $1 AND state = 'deleting'
                 ORDER BY sha256 LIMIT $2",
                pool,
                batch,
            )
            .fetch_all(self.db.pool())
            .await?;
            for sha256 in &deleting {
                self.finish_deleting(pool, sha256).await?;
                stats.deleted += 1;
            }
            if (deleting.len() as i64) < batch {
                break;
            }
            tokio::time::sleep(self.settings.gc_batch_pause).await;
        }

        // unheld objects past their grace
        loop {
            let candidates = sqlx::query_scalar!(
                "SELECT o.sha256 FROM store.objects o
                 WHERE o.pool = $1 AND o.state = 'present'
                   AND o.last_held_at < now() - make_interval(secs => $2)
                   AND NOT EXISTS (
                       SELECT 1 FROM store.holds h
                       WHERE h.pool = o.pool AND h.sha256 = o.sha256
                         AND (h.expires_at IS NULL OR h.expires_at > now()))
                 ORDER BY o.sha256 LIMIT $3",
                pool,
                grace,
                batch,
            )
            .fetch_all(self.db.pool())
            .await?;
            for sha256 in &candidates {
                // Lock `FOR UPDATE` first so every in-flight `FOR KEY SHARE` hold commits or rolls
                // back before the separate `UPDATE` checks `store.holds` in a fresh READ COMMITTED
                // snapshot.
                let claimed = self
                    .db
                    .transaction(Isolation::ReadCommitted, |tx| {
                        Box::pin(async move {
                            let locked = sqlx::query_scalar!(
                                "SELECT 1 FROM store.objects
                                 WHERE pool = $1 AND sha256 = $2 AND state = 'present'
                                 FOR UPDATE",
                                pool,
                                sha256,
                            )
                            // one short transaction per candidate keeps FOR UPDATE locks narrow
                            .fetch_optional(tx.conn())
                            .await?
                            .is_some();
                            if !locked {
                                return Ok::<_, DbError>(false);
                            }
                            Ok(sqlx::query!(
                                "UPDATE store.objects o SET state = 'deleting'
                                 WHERE o.pool = $1 AND o.sha256 = $2 AND o.state = 'present'
                                   AND o.last_held_at < now() - make_interval(secs => $3)
                                   AND NOT EXISTS (
                                       SELECT 1 FROM store.holds h
                                       WHERE h.pool = o.pool AND h.sha256 = o.sha256
                                         AND (h.expires_at IS NULL OR h.expires_at > now()))",
                                pool,
                                sha256,
                                grace,
                            )
                            // one short transaction per candidate keeps FOR UPDATE locks narrow
                            .execute(tx.conn())
                            .await?
                            .rows_affected()
                                > 0)
                        })
                    })
                    .await?;
                if claimed {
                    self.finish_deleting(pool, sha256).await?;
                    stats.deleted += 1;
                }
            }
            if (candidates.len() as i64) < batch {
                break;
            }
            tokio::time::sleep(self.settings.gc_batch_pause).await;
        }

        // expired holds, which would otherwise stay on an object another hold keeps
        loop {
            let mut tx = self.db.begin().await?;
            let pruned = sqlx::query!(
                "DELETE FROM store.holds WHERE (pool, sha256, holder_kind, holder_id) IN (
                     SELECT pool, sha256, holder_kind, holder_id FROM store.holds
                     WHERE pool = $1 AND expires_at <= now()
                     ORDER BY sha256, holder_kind, holder_id LIMIT $2)",
                pool,
                batch,
            )
            .execute(tx.conn())
            .await?
            .rows_affected();
            tx.commit().await?;
            stats.holds_pruned += pruned;
            if (pruned as i64) < batch {
                break;
            }
            tokio::time::sleep(self.settings.gc_batch_pause).await;
        }
        Ok(stats)
    }

    /// The pools this bucket has, in name order.
    pub fn pools(&self) -> impl Iterator<Item = (&str, Retention)> {
        self.settings
            .pools
            .iter()
            .map(|(name, config)| (name.as_str(), config.retention))
    }

    /// ace3's `cas orphans`: lists the pool's keys in the bucket and deletes the bytes no index row
    /// names, once they're older than `orphan_grace` at `now`, so a put still in its transaction, which
    /// uploads before it commits, isn't taken for one. A key the bucket's naming doesn't make is
    /// counted and left. This is the one operation that lists the bucket, so it runs weekly, as in
    /// ace3.
    pub async fn orphans(
        &self,
        pool: &str,
        now: DateTime<Utc>,
    ) -> Result<OrphanStats, BucketError> {
        self.pool(pool)?;
        let prefix = format!("{pool}/");
        let cutoff = now.timestamp()
            - i64::try_from(self.settings.orphan_grace.as_secs()).unwrap_or(i64::MAX);
        let mut stats = OrphanStats::default();
        let listed = self.store.list_entries(&prefix).await?;
        let batch = usize::try_from(self.settings.gc_batch_size.max(1)).unwrap_or(500);
        for chunk in listed.chunks(batch) {
            let mut named = Vec::new();
            for entry in chunk {
                stats.scanned += 1;
                match sha256_of_key(pool, &entry.key) {
                    Some(sha256) => named.push((entry, sha256)),
                    None => {
                        tracing::warn!(pool, key = %entry.key, "a key the bucket's naming doesn't make");
                        stats.unrecognized += 1;
                    }
                }
            }
            let hexes: Vec<String> = named.iter().map(|(_, sha256)| sha256.to_hex()).collect();
            // any state: an object GC is deleting isn't an orphan, GC finishes it
            let present: std::collections::BTreeSet<String> = sqlx::query_scalar!(
                "SELECT sha256 FROM store.objects WHERE pool = $1 AND sha256 = ANY($2)",
                pool,
                &hexes,
            )
            .fetch_all(self.db.pool())
            .await?
            .into_iter()
            .collect();
            for (entry, sha256) in named {
                if present.contains(&sha256.to_hex()) {
                    continue;
                }
                stats.orphaned += 1;
                if entry.modified_seconds >= cutoff {
                    stats.within_grace += 1;
                    continue;
                }
                self.store.delete(pool, &sha256).await?;
                stats.deleted += 1;
                stats.bytes_reclaimed += entry.size;
            }
        }
        if stats.deleted > 0 {
            tracing::info!(
                pool,
                deleted = stats.deleted,
                bytes = stats.bytes_reclaimed,
                "removed bytes with no index row"
            );
        }
        Ok(stats)
    }

    /// ace3's `cas verify`: re-hashes up to `verify_sample` of the pool's objects, from a random
    /// point in hash order and round, downloading each past the node's cache, and records
    /// `verified_at` on the intact ones. A corrupt or missing object is listed and logged, never
    /// deleted. One GC deleted since the sample was taken isn't a failure.
    pub async fn verify(&self, pool: &str) -> Result<VerifyStats, BucketError> {
        self.pool(pool)?;
        let start = Sha256(rand_bytes()).to_hex();
        let sample = self.settings.verify_sample;
        let mut sampled = sqlx::query_scalar!(
            "SELECT sha256 FROM store.objects WHERE pool = $1 AND state = 'present' AND sha256 >= $2
             ORDER BY sha256 LIMIT $3",
            pool,
            start,
            sample,
        )
        .fetch_all(self.db.pool())
        .await?;
        let rest = sample - i64::try_from(sampled.len()).unwrap_or(i64::MAX);
        if rest > 0 {
            sampled.extend(
                sqlx::query_scalar!(
                    "SELECT sha256 FROM store.objects
                     WHERE pool = $1 AND state = 'present' AND sha256 < $2
                     ORDER BY sha256 LIMIT $3",
                    pool,
                    start,
                    rest,
                )
                .fetch_all(self.db.pool())
                .await?,
            );
        }
        let mut stats = VerifyStats::default();
        for hex in sampled {
            stats.checked += 1;
            let sha256: Sha256 = hex
                .parse()
                .map_err(|e| DbError::Decode(format!("store.objects sha256 {hex}: {e}")))?;
            match self.store.verify(pool, &sha256).await {
                Ok(()) => {
                    sqlx::query!(
                        "UPDATE store.objects SET verified_at = now() WHERE pool = $1 AND sha256 = $2",
                        pool,
                        hex,
                    )
                    .execute(self.db.pool())
                    .await?;
                    stats.verified += 1;
                }
                Err(StoreError::NotFound { .. }) if self.object(pool, &sha256).await?.is_none() => {
                    stats.removed += 1;
                }
                Err(StoreError::NotFound { .. }) => {
                    tracing::error!(pool, %sha256, "an object in the index isn't in the bucket");
                    stats.missing.push(sha256);
                }
                Err(StoreError::Integrity { actual, .. }) => {
                    tracing::error!(pool, %sha256, %actual, "an object's bytes don't match its name");
                    stats.corrupt.push(sha256);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(stats)
    }

    /// Deletes a claimed object's bytes, then its row.
    /// Finishes a purge `claim_purge_in` claimed: deletes the bytes, then the object's row. A purge
    /// that fails here leaves the object `deleting`, which a later purge, or GC, finishes.
    pub async fn finish_purge(&self, pool: &str, sha256: &Sha256) -> Result<(), BucketError> {
        self.pool(pool)?;
        self.finish_deleting(pool, &sha256.to_hex()).await
    }

    async fn finish_deleting(&self, pool: &str, sha256: &str) -> Result<(), BucketError> {
        let parsed: Sha256 = sha256
            .parse()
            .map_err(|e| DbError::Decode(format!("store.objects sha256 {sha256}: {e}")))?;
        self.store.delete(pool, &parsed).await?;
        let mut tx = self.db.begin().await?;
        sqlx::query!(
            "DELETE FROM store.objects WHERE pool = $1 AND sha256 = $2 AND state = 'deleting'",
            pool,
            sha256,
        )
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "store.object_state", rename_all = "snake_case")]
enum ObjectState {
    Present,
    Deleting,
}

/// Claims an object for a purge inside the caller's transaction, as ace3's `CASPool.purge` does: every
/// hold on it goes and it turns `deleting`, so nothing can hold it again, whatever held it. Its bytes go
/// with `Bucket::finish_purge` once the transaction commits. False when the pool has no such object;
/// one already `deleting` is claimed again, so a purge that didn't finish can be retried.
pub async fn claim_purge_in(
    tx: &mut Tx<'_>,
    pool: &str,
    sha256: &Sha256,
) -> Result<bool, BucketError> {
    let hex = sha256.to_hex();
    // Lock `FOR UPDATE` so in-flight `FOR KEY SHARE` holds commit before this flips the object
    // to `deleting` and clears every hold on it.
    let locked = sqlx::query_scalar!(
        "SELECT 1 FROM store.objects WHERE pool = $1 AND sha256 = $2 FOR UPDATE",
        pool,
        hex,
    )
    .fetch_optional(tx.conn())
    .await?
    .is_some();
    if !locked {
        return Ok(false);
    }
    sqlx::query!(
        "UPDATE store.objects SET state = 'deleting' WHERE pool = $1 AND sha256 = $2",
        pool,
        hex,
    )
    .execute(tx.conn())
    .await?;
    sqlx::query!(
        "DELETE FROM store.holds WHERE pool = $1 AND sha256 = $2",
        pool,
        hex,
    )
    .execute(tx.conn())
    .await?;
    Ok(true)
}

/// `Bucket::release`, inside the caller's transaction, so a row that holds an object and its hold
/// go together. Only this hold goes: an object another hold keeps, such as a root's, stays, and
/// one that nothing holds any more lives for its pool's grace from now. False when there was no
/// such hold.
pub async fn release_in(
    tx: &mut Tx<'_>,
    pool: &str,
    sha256: &Sha256,
    hold: &Hold,
) -> Result<bool, BucketError> {
    let hex = sha256.to_hex();
    let released = sqlx::query!(
        "DELETE FROM store.holds
         WHERE pool = $1 AND sha256 = $2 AND holder_kind = $3 AND holder_id = $4",
        pool,
        hex,
        hold.kind,
        hold.id,
    )
    .execute(tx.conn())
    .await?
    .rows_affected()
        > 0;
    if released {
        sqlx::query!(
            "UPDATE store.objects SET last_held_at = now() WHERE pool = $1 AND sha256 = $2",
            pool,
            hex,
        )
        .execute(tx.conn())
        .await?;
    }
    Ok(released)
}

/// Releases every hold in `pool` of the holders of `kind` with these ids, such as the roots a cleanup
/// deleted, inside the caller's transaction, as `release_in` releases one: each object that loses a
/// hold lives for its pool's grace from now unless another hold keeps it. Returns how many holds went.
pub async fn release_holders_in(
    tx: &mut Tx<'_>,
    pool: &str,
    kind: &str,
    ids: &[String],
) -> Result<u64, BucketError> {
    let mut released = sqlx::query_scalar!(
        "DELETE FROM store.holds
         WHERE pool = $1 AND holder_kind = $2 AND holder_id = ANY($3)
         RETURNING sha256",
        pool,
        kind,
        ids,
    )
    .fetch_all(tx.conn())
    .await?;
    let holds = released.len() as u64;
    released.sort_unstable();
    released.dedup();
    if !released.is_empty() {
        // Lock rows strictly in ascending sha256 order before updating so a sequential or bitmap
        // heap scan cannot invert row-lock order against concurrent bucket puts or cleanups (#63).
        sqlx::query!(
            "SELECT sha256 FROM store.objects
             WHERE pool = $1 AND sha256 = ANY($2)
             ORDER BY sha256
             FOR NO KEY UPDATE",
            pool,
            &released,
        )
        .fetch_all(tx.conn())
        .await?;
        sqlx::query!(
            "UPDATE store.objects SET last_held_at = now() WHERE pool = $1 AND sha256 = ANY($2)",
            pool,
            &released,
        )
        .execute(tx.conn())
        .await?;
    }
    Ok(holds)
}

/// Locks the object's row `FOR KEY SHARE` until the transaction ends; its state, or none when the
/// pool hasn't it. Concurrent holds and releases (`FOR NO KEY UPDATE`) don't conflict with it;
/// only GC and purge claims (`FOR UPDATE`) and deletes do.
async fn lock_row_shared(
    tx: &mut Tx<'_>,
    pool: &str,
    sha256: &str,
) -> Result<Option<ObjectState>, BucketError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT state AS "state: ObjectState" FROM store.objects
               WHERE pool = $1 AND sha256 = $2 FOR KEY SHARE"#,
        pool,
        sha256,
    )
    .fetch_optional(tx.conn())
    .await?)
}

/// Locks every existing object row for `sha256s` in ascending `sha256` order `FOR KEY SHARE` until
/// the transaction ends.
async fn lock_rows_shared(
    tx: &mut Tx<'_>,
    pool: &str,
    sha256s: &[String],
) -> Result<Vec<(String, ObjectState)>, BucketError> {
    let rows = sqlx::query!(
        r#"SELECT sha256, state AS "state: ObjectState" FROM store.objects
               WHERE pool = $1 AND sha256 = ANY($2)
               ORDER BY sha256
               FOR KEY SHARE"#,
        pool,
        sha256s,
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(rows.into_iter().map(|r| (r.sha256, r.state)).collect())
}

async fn take_hold(
    tx: &mut Tx<'_>,
    pool: &str,
    sha256: &str,
    hold: &Hold,
) -> Result<(), BucketError> {
    sqlx::query!(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (pool, sha256, holder_kind, holder_id)
         DO UPDATE SET expires_at = EXCLUDED.expires_at
         WHERE store.holds.expires_at IS DISTINCT FROM EXCLUDED.expires_at",
        pool,
        sha256,
        hold.kind,
        hold.id,
        hold.expires_at,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Upserts `hold` on every sha256 in `sha256s` in one statement. Callers lock `store.objects`
/// rows first (`FOR KEY SHARE` or exclusive insert) and pass sorted, deduplicated hex digests.
pub(crate) async fn take_holds(
    tx: &mut Tx<'_>,
    pool: &str,
    sha256s: &[String],
    hold: &Hold,
) -> Result<(), DbError> {
    if sha256s.is_empty() {
        return Ok(());
    }
    sqlx::query!(
        "INSERT INTO store.holds (pool, sha256, holder_kind, holder_id, expires_at)
         SELECT $1, sha256, $3, $4, $5 FROM unnest($2::text[]) AS sha256
         ON CONFLICT (pool, sha256, holder_kind, holder_id)
         DO UPDATE SET expires_at = EXCLUDED.expires_at
         WHERE store.holds.expires_at IS DISTINCT FROM EXCLUDED.expires_at",
        pool,
        sha256s,
        hold.kind,
        hold.id,
        hold.expires_at,
    )
    .execute(tx.conn())
    .await?;
    Ok(())
}
