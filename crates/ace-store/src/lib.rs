//! The content-addressed bucket (PLAN.md 2.5): bytes stored by their sha256 in an S3 bucket,
//! in named pools, with a size-capped cache of them on each node.
//!
//! This is ace3's CAS (`docs/CAS.md`) grown into the only file store. An object's key is
//! `<pool>/<sha[0..2]>/<sha[2..4]>/<sha>`, and dedup happens within a pool. This crate moves
//! bytes. Which objects exist, what holds them and when one may be deleted is the index in
//! ace-core's `store` schema, which never lists the bucket to find out.
//!
//! A put spools the bytes to a temporary file on the node while hashing them and uploads them
//! unless the bucket already has them. The spooled file then joins the node's cache. Nothing here
//! reads what the bytes are: a file's type is found by the core's type step, a contained task
//! (PLAN.md decision 25), so no hostile bytes are parsed in the core's process. A get
//! reads the node's cache first and fills it from the bucket otherwise, checking the bytes'
//! sha256 before they reach the cache.
//!
//! The client signs with static keys or with the AWS credential chain, such as an EC2 instance
//! role, and takes its region from the chain when none is set ([`aws`]).

pub mod aws;
mod cache;
mod config;
pub mod s3_config;
mod spool;

use std::path::Path;

use ace_results::Sha256;
use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{BehaviorVersion, RequestChecksumCalculation, ResponseChecksumValidation};
use aws_sdk_s3::error::DisplayErrorContext;
use aws_sdk_s3::presigning::PresigningConfig;
use aws_sdk_s3::primitives::ByteStream;
use sha2::Digest;
use tokio::io::AsyncWriteExt;

pub use cache::{CacheStats, CachedFile, NodeCache};
pub use config::{ACCESS_KEY_VARIABLE, BucketConfig, SECRET_KEY_VARIABLE};
pub use spool::Spooled;

/// The key prefix of files a worker uploads before the core checks them (`Store::upload_key`).
/// It isn't a pool: a file reaches its pool only after its bytes match its name.
pub const UPLOADS: &str = "uploads";

/// A request the bucket accepts without credentials until it expires: a URL, and headers the
/// signature covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presigned {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// How long connecting to the bucket may take.
pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long one call to the bucket may take, retries included: long enough for a large file.
pub const OPERATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

/// The node cache's default cap, ace3's `cas.read_cache.max_bytes`: 10 GiB.
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 10 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0} isn't set")]
    MissingConfig(&'static str),
    #[error("invalid pool name {0:?}: use lowercase letters, digits, - and _")]
    InvalidPool(String),
    #[error("{key} isn't in the bucket")]
    NotFound { key: String },
    #[error("{key} holds bytes whose sha256 is {actual}")]
    Integrity { key: String, actual: Sha256 },
    #[error("bucket {operation} of {key}: {message}")]
    Bucket {
        operation: &'static str,
        key: String,
        message: String,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// The bucket and this node's cache of it.
#[derive(Debug, Clone)]
pub struct Store {
    s3: aws_sdk_s3::Client,
    bucket: String,
    cache: NodeCache,
}

impl Store {
    /// The client for `config`'s bucket. It waits only to find the region when none is given,
    /// which may ask the instance metadata service; credentials from the chain are fetched on the
    /// first request.
    pub async fn new(config: &BucketConfig, cache: NodeCache) -> Store {
        let region = config.access.region().await;
        tracing::info!(
            bucket = %config.bucket,
            region = %region,
            credentials = config.access.source(),
            "the bucket's client"
        );
        let mut s3 = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .credentials_provider(config.access.credentials(Some(region.clone())))
            .region(region)
            .force_path_style(config.path_style)
            // Checksums only where S3 requires them: not every S3-compatible server takes the
            // SDK's default CRC32 trailers, and gets are checked against the sha256 anyway.
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
            // every call is bounded, a large file's included (PLAN.md 2.21)
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(CONNECT_TIMEOUT)
                    .operation_timeout(OPERATION_TIMEOUT)
                    .build(),
            );
        if let Some(endpoint) = &config.endpoint {
            s3 = s3.endpoint_url(endpoint);
        }
        Store {
            s3: aws_sdk_s3::Client::from_conf(s3.build()),
            bucket: config.bucket.clone(),
            cache,
        }
    }

    pub fn cache(&self) -> &NodeCache {
        &self.cache
    }

    /// The object's key in the bucket.
    pub fn key(pool: &str, sha256: &Sha256) -> Result<String, StoreError> {
        check_pool(pool)?;
        let hex = sha256.to_hex();
        Ok(format!("{pool}/{}/{}/{hex}", &hex[..2], &hex[2..4]))
    }

    /// Where a worker uploads a file its task wrote: `uploads/<task>/<sha256>`, a key of the
    /// task's own, so a worker can't put bytes under a pool's name for them.
    pub fn upload_key(task: i64, sha256: &Sha256) -> String {
        format!("{UPLOADS}/{task}/{}", sha256.to_hex())
    }

    /// Where a pool uploads a file an action collected (PLAN.md 7.9): `uploads/actions/<id>/<sha256>`,
    /// apart from every task's.
    pub fn action_upload_key(action: i64, sha256: &Sha256) -> String {
        format!("{UPLOADS}/actions/{action}/{}", sha256.to_hex())
    }

    /// A URL that downloads the object until `expires`.
    pub async fn presign_get(
        &self,
        pool: &str,
        sha256: &Sha256,
        expires: std::time::Duration,
    ) -> Result<Presigned, StoreError> {
        let key = Store::key(pool, sha256)?;
        let request = self
            .s3
            .get_object()
            .bucket(&self.bucket)
            .key(&key)
            .presigned(presigning(expires, &key)?)
            .await
            .map_err(|e| bucket_error("presign get", key.clone(), e))?;
        Ok(presigned(&request))
    }

    /// A URL that uploads `size` bytes to `key` until `expires`.
    pub async fn presign_put(
        &self,
        key: &str,
        size: u64,
        expires: std::time::Duration,
    ) -> Result<Presigned, StoreError> {
        let request = self
            .s3
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .content_length(i64::try_from(size).unwrap_or(i64::MAX))
            .presigned(presigning(expires, key)?)
            .await
            .map_err(|e| bucket_error("presign put", key.to_owned(), e))?;
        Ok(presigned(&request))
    }

    /// Downloads `key` and spools it on this node, failing unless its sha256 is `expected`,
    /// as when the core checks a file a worker uploaded.
    pub async fn spool_key(&self, key: &str, expected: &Sha256) -> Result<Spooled, StoreError> {
        let response = match self
            .s3
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) if e.as_service_error().is_some_and(|e| e.is_no_such_key()) => {
                return Err(StoreError::NotFound {
                    key: key.to_owned(),
                });
            }
            Err(e) => return Err(bucket_error("get", key.to_owned(), e)),
        };
        let mut reader = response.body.into_async_read();
        let spooled = Spooled::from_reader(&self.cache, &mut reader).await?;
        if spooled.sha256 != *expected {
            return Err(StoreError::Integrity {
                key: key.to_owned(),
                actual: spooled.sha256,
            });
        }
        Ok(spooled)
    }

    /// Deletes `key`, which isn't an object of a pool, such as an upload. A missing key is not
    /// an error.
    pub async fn delete_key(&self, key: &str) -> Result<(), StoreError> {
        self.s3
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| bucket_error("delete", key.to_owned(), e))?;
        Ok(())
    }

    /// Spools `bytes` on this node, with their sha256 and size.
    pub async fn spool_bytes(&self, bytes: &[u8]) -> Result<Spooled, StoreError> {
        Spooled::from_reader(&self.cache, &mut &bytes[..]).await
    }

    /// Spools a copy of the file at `path`.
    pub async fn spool_file(&self, path: &Path) -> Result<Spooled, StoreError> {
        let mut file = tokio::fs::File::open(path).await?;
        Spooled::from_reader(&self.cache, &mut file).await
    }

    /// Spools what `reader` yields until it ends, such as a submitted file's upload.
    pub async fn spool_reader(
        &self,
        reader: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    ) -> Result<Spooled, StoreError> {
        Spooled::from_reader(&self.cache, reader).await
    }

    /// True when the bucket has the object.
    pub async fn exists(&self, pool: &str, sha256: &Sha256) -> Result<bool, StoreError> {
        let key = Store::key(pool, sha256)?;
        match self
            .s3
            .head_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if e.as_service_error().is_some_and(|e| e.is_not_found()) => Ok(false),
            Err(e) => Err(bucket_error("head", key, e)),
        }
    }

    /// Uploads spooled bytes to `pool`, as `application/octet-stream`: the store doesn't read what
    /// they are. Uploading bytes the bucket already has rewrites the same object. Files larger
    /// than 8 MiB use S3 multipart upload (8 MiB parts).
    pub async fn upload(&self, pool: &str, spooled: &Spooled) -> Result<(), StoreError> {
        const MULTIPART_PART_BYTES: u64 = 8 << 20;
        let key = Store::key(pool, &spooled.sha256)?;
        if spooled.size <= MULTIPART_PART_BYTES {
            let body = ByteStream::from_path(spooled.path())
                .await
                .map_err(|e| bucket_error("read for upload", key.clone(), e))?;
            self.s3
                .put_object()
                .bucket(&self.bucket)
                .key(&key)
                .content_type("application/octet-stream")
                .content_length(i64::try_from(spooled.size).unwrap_or(i64::MAX))
                .body(body)
                .send()
                .await
                .map_err(|e| bucket_error("put", key, e))?;
            return Ok(());
        }
        self.upload_multipart(&key, spooled, MULTIPART_PART_BYTES)
            .await
    }

    async fn upload_multipart(
        &self,
        key: &str,
        spooled: &Spooled,
        part_size: u64,
    ) -> Result<(), StoreError> {
        use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
        use tokio::io::AsyncReadExt as _;

        let created = self
            .s3
            .create_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .content_type("application/octet-stream")
            .send()
            .await
            .map_err(|e| bucket_error("create multipart upload", key.to_owned(), e))?;
        let upload_id = created.upload_id().ok_or_else(|| StoreError::Bucket {
            operation: "create multipart upload",
            key: key.to_owned(),
            message: "S3 returned no upload_id".to_owned(),
        })?;

        let result: Result<Vec<CompletedPart>, StoreError> = async {
            let mut file = tokio::fs::File::open(spooled.path()).await?;
            let mut parts = Vec::new();
            let mut part_number: i32 = 1;
            let mut buf = vec![0u8; usize::try_from(part_size).unwrap_or(8 << 20)];
            loop {
                let mut filled = 0;
                while filled < buf.len() {
                    let n = file.read(&mut buf[filled..]).await?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                let out = self
                    .s3
                    .upload_part()
                    .bucket(&self.bucket)
                    .key(key)
                    .upload_id(upload_id)
                    .part_number(part_number)
                    .content_length(i64::try_from(filled).unwrap_or(i64::MAX))
                    .body(ByteStream::from(buf[..filled].to_vec()))
                    .send()
                    .await
                    .map_err(|e| bucket_error("upload part", key.to_owned(), e))?;
                parts.push(
                    CompletedPart::builder()
                        .part_number(part_number)
                        .set_e_tag(out.e_tag().map(str::to_owned))
                        .build(),
                );
                part_number += 1;
            }
            Ok(parts)
        }
        .await;

        let parts = match result {
            Ok(parts) => parts,
            Err(err) => {
                if let Err(abort_err) = self
                    .s3
                    .abort_multipart_upload()
                    .bucket(&self.bucket)
                    .key(key)
                    .upload_id(upload_id)
                    .send()
                    .await
                {
                    tracing::warn!(
                        key,
                        upload_id,
                        "aborting failed multipart upload failed: {}",
                        DisplayErrorContext(abort_err)
                    );
                }
                return Err(err);
            }
        };

        self.s3
            .complete_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(parts))
                    .build(),
            )
            .send()
            .await
            .map_err(|e| bucket_error("complete multipart upload", key.to_owned(), e))?;
        Ok(())
    }

    /// Moves spooled bytes into this node's cache, since the node already has them.
    pub async fn keep(&self, pool: &str, spooled: Spooled) -> Result<CachedFile, StoreError> {
        check_pool(pool)?;
        let sha256 = spooled.sha256;
        self.insert(pool, sha256, spooled.into_temp()).await
    }

    /// Moves a finished temporary file into the cache on a blocking thread, since the cache may
    /// walk its directory to evict.
    async fn insert(
        &self,
        pool: &str,
        sha256: Sha256,
        temp: tempfile::NamedTempFile,
    ) -> Result<CachedFile, StoreError> {
        let cache = self.cache.clone();
        let pool = pool.to_owned();
        let inserted = tokio::task::spawn_blocking(move || cache.insert(&pool, &sha256, temp))
            .await
            .map_err(|e| std::io::Error::other(format!("the cache's thread failed: {e}")))?;
        Ok(inserted?)
    }

    /// The object's bytes, from this node's cache, or from the bucket into the cache.
    pub async fn get(&self, pool: &str, sha256: &Sha256) -> Result<CachedFile, StoreError> {
        let key = Store::key(pool, sha256)?;
        if let Some(file) = self.cache.open(pool, sha256)? {
            return Ok(file);
        }
        let response = match self
            .s3
            .get_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) if e.as_service_error().is_some_and(|e| e.is_no_such_key()) => {
                return Err(StoreError::NotFound { key });
            }
            Err(e) => return Err(bucket_error("get", key, e)),
        };
        let temp = self.cache.temp_file()?;
        let mut out = tokio::fs::File::from_std(temp.reopen()?);
        let mut hasher = sha2::Sha256::new();
        let mut body = response.body;
        while let Some(chunk) = body
            .try_next()
            .await
            .map_err(|e| bucket_error("read", key.clone(), e))?
        {
            hasher.update(&chunk);
            out.write_all(&chunk).await?;
        }
        out.flush().await?;
        out.sync_all().await?;
        drop(out);
        let actual = Sha256(hasher.finalize().into());
        if actual != *sha256 {
            return Err(StoreError::Integrity { key, actual });
        }
        self.insert(pool, actual, temp).await
    }

    /// Deletes the object from the bucket and from this node's cache. Deleting one that isn't
    /// there is not an error.
    pub async fn delete(&self, pool: &str, sha256: &Sha256) -> Result<(), StoreError> {
        let key = Store::key(pool, sha256)?;
        self.s3
            .delete_object()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
            .map_err(|e| bucket_error("delete", key, e))?;
        self.cache.remove(pool, sha256)?;
        Ok(())
    }

    /// The keys in the bucket that start with `prefix`. Only maintenance and tests list the
    /// bucket; the index decides what exists.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        Ok(self
            .list_entries(prefix)
            .await?
            .into_iter()
            .map(|entry| entry.key)
            .collect())
    }

    /// `list`, with each key's size and when it was last written, as the orphan sweep needs.
    pub async fn list_entries(&self, prefix: &str) -> Result<Vec<Listed>, StoreError> {
        let mut entries = Vec::new();
        let mut pages = self
            .s3
            .list_objects_v2()
            .bucket(&self.bucket)
            .prefix(prefix)
            .into_paginator()
            .send();
        while let Some(page) = pages.next().await {
            let page = page.map_err(|e| bucket_error("list", prefix.to_owned(), e))?;
            entries.extend(page.contents().iter().filter_map(|object| {
                Some(Listed {
                    key: object.key()?.to_owned(),
                    size: u64::try_from(object.size().unwrap_or_default()).unwrap_or_default(),
                    // a server that gives no time gets the epoch, so it counts as old
                    modified_seconds: object.last_modified().map_or(0, |t| t.secs()),
                })
            }));
        }
        Ok(entries)
    }

    /// Downloads the object from the bucket, past this node's cache, and checks its bytes against
    /// its name: what ace3's `cas verify` does to a sample. `NotFound` when the bucket hasn't got
    /// it, `Integrity` when its bytes hash to something else. The download is thrown away.
    pub async fn verify(&self, pool: &str, sha256: &Sha256) -> Result<(), StoreError> {
        let key = Store::key(pool, sha256)?;
        self.spool_key(&key, sha256).await.map(drop)
    }

    /// Writes `bytes` under `key` as they are, whatever their hash. For tests that need bytes the
    /// index doesn't know of, or bytes that don't match their name.
    #[doc(hidden)]
    pub async fn put_raw(&self, key: &str, bytes: Vec<u8>) -> Result<(), StoreError> {
        self.s3
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(bytes))
            .send()
            .await
            .map_err(|e| bucket_error("put", key.to_owned(), e))?;
        Ok(())
    }
}

/// A key `Store::list_entries` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub key: String,
    pub size: u64,
    /// When it was last written, in seconds since the epoch.
    pub modified_seconds: i64,
}

fn presigning(expires: std::time::Duration, key: &str) -> Result<PresigningConfig, StoreError> {
    PresigningConfig::expires_in(expires).map_err(|e| StoreError::Bucket {
        operation: "presign",
        key: key.to_owned(),
        message: e.to_string(),
    })
}

fn presigned(request: &aws_sdk_s3::presigning::PresignedRequest) -> Presigned {
    Presigned {
        url: request.uri().to_owned(),
        headers: request
            .headers()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect(),
    }
}

fn check_pool(pool: &str) -> Result<(), StoreError> {
    let valid = !pool.is_empty()
        && pool
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(StoreError::InvalidPool(pool.to_owned()))
    }
}

fn bucket_error(operation: &'static str, key: String, error: impl std::error::Error) -> StoreError {
    StoreError::Bucket {
        operation,
        key,
        message: DisplayErrorContext(error).to_string(),
    }
}
