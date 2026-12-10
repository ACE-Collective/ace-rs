//! Root-scoped short-lived cache with single-flight in-flight claims (issue #70).
//!
//! Tasks of one lookup module in one root often ask a vendor the same question, for example one
//! search per message shared by every delivery of it. Before the first task writes a stored
//! `analysis.results` row, or while it delays with `Outcome::Delay` after an empty vendor answer,
//! its siblings see nothing in the tree and would each call the vendor and spend a rate-limit
//! slot.
//!
//! A lookup opts in with `Module::USES_ROOT_CACHE = true` and coordinates through three lease-API
//! reads (`crates/ace-core/src/reads.md`, *Root cache*):
//!
//! - `TaskContext::root_cache_claim` atomically checks `(root, module, key)`. If a live answer is
//!   stored, it returns `RootCacheClaim::Hit`. If another task in the same root holds a live
//!   in-flight claim, it returns `RootCacheClaim::InFlight { wait }` so the caller delays without
//!   calling the vendor or spending a rate-limit slot. Otherwise this task owns the claim
//!   (`RootCacheClaim::Claimed`).
//! - `TaskContext::root_cache_put` stores a JSON answer with a short TTL and clears the in-flight
//!   claim so siblings reuse the answer even if the claiming task then delays.
//! - `TaskContext::root_cache_release` releases this task's unfulfilled in-flight claim early. The
//!   core also releases any unfulfilled claim automatically when the claiming task ends, delays,
//!   fails, cancels, is released, or has its lease reaped, and claims expire at `claim_ttl`.
//!
//! Entries are keyed by `(root_id, module, key)`, so each module (or named module instance) shares
//! only among its own tasks in one root. Only a lookup may opt in; `Manifest::parser` refuses a
//! parser that sets `Module::USES_ROOT_CACHE`.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The read that checks the root cache or acquires an in-flight claim.
pub const CLAIM_READ: &str = "root-cache-claim";
/// The read that writes a short-lived answer to the root cache.
pub const PUT_READ: &str = "root-cache-put";
/// The read that releases this task's unfulfilled in-flight claim.
pub const RELEASE_READ: &str = "root-cache-release";

/// Maximum key length in Unicode scalar values, matching the table's `char_length` check.
pub const MAX_KEY_LEN: usize = 256;
/// Maximum serialized JSON byte size for a cached value (1 MiB).
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;
/// Shortest non-zero TTL or remaining wait returned by the SDK.
pub const MIN_TTL: Duration = Duration::from_millis(1);
/// Longest TTL for an in-flight claim (1 hour).
pub const MAX_CLAIM_TTL: Duration = Duration::from_secs(3600);
/// Longest TTL for a stored answer (1 day).
pub const MAX_TTL: Duration = Duration::from_secs(24 * 3600);

/// A live stored answer returned by `TaskContext::root_cache_claim`.
#[derive(Debug, Clone, PartialEq)]
pub struct RootCacheHit {
    pub value: Value,
    /// Remaining lifetime of the stored entry by the database's clock (at least `MIN_TTL`).
    pub remaining: Duration,
}

/// The outcome of `TaskContext::root_cache_claim`.
#[derive(Debug, Clone, PartialEq)]
pub enum RootCacheClaim {
    /// This task owns the single-flight claim. Query the vendor and call
    /// `TaskContext::root_cache_put` to share the answer; if the task ends without writing, the
    /// core releases the claim.
    Claimed,
    /// A sibling task in the same root stored a live answer for this key.
    Hit(RootCacheHit),
    /// Another task in the same root holds a live in-flight claim for this key. Delay rather than
    /// calling the vendor or spending a rate-limit slot.
    InFlight {
        /// Remaining lifetime of the in-flight claim by the database's clock (at least `MIN_TTL`).
        wait: Duration,
    },
}

/// `root-cache-claim`'s request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub key: String,
    pub claim_ttl_seconds: f64,
}

/// `root-cache-claim`'s answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClaimAnswer {
    Claimed {},
    Hit {
        value: Value,
        remaining_seconds: f64,
    },
    InFlight {
        wait_seconds: f64,
    },
}

/// `root-cache-put`'s request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutRequest {
    pub key: String,
    pub value: Value,
    pub ttl_seconds: f64,
}

/// `root-cache-put`'s answer: when the stored answer expires, by the database's clock.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutAnswer {
    pub expires_at: DateTime<Utc>,
}

/// `root-cache-release`'s request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseRequest {
    pub key: String,
}

/// `root-cache-release`'s answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAnswer {
    /// True if this task held an unfulfilled in-flight claim for the key and released it.
    pub released: bool,
}

/// Validates a root cache key: 1 to `MAX_KEY_LEN` characters and no NUL byte.
pub fn check_key(key: &str) -> Result<(), String> {
    let len = key.chars().count();
    if len == 0 || len > MAX_KEY_LEN {
        return Err(format!(
            "the root cache key length {len} isn't between 1 and {MAX_KEY_LEN} characters"
        ));
    }
    if key.contains('\0') {
        return Err("the root cache key must not contain NUL bytes".to_owned());
    }
    Ok(())
}

/// Validates `seconds` as a finite duration greater than 0 and at most `max`.
fn bounded(what: &str, seconds: f64, max: Duration) -> Result<Duration, String> {
    if seconds.is_finite() && seconds > 0.0 && seconds <= max.as_secs_f64() {
        Ok(Duration::from_secs_f64(seconds))
    } else {
        Err(format!(
            "a {what} of {seconds} seconds isn't more than 0 and at most {}",
            max.as_secs()
        ))
    }
}

/// Checks that `value`'s compact JSON encoding fits within `MAX_VALUE_BYTES` without allocating.
pub fn check_value_size(value: &Value) -> Result<usize, String> {
    struct BoundedCounter {
        bytes: usize,
        limit: usize,
    }
    impl std::io::Write for BoundedCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes = self.bytes.saturating_add(buf.len());
            if self.bytes > self.limit {
                return Err(std::io::Error::other("exceeds limit"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = BoundedCounter {
        bytes: 0,
        limit: MAX_VALUE_BYTES,
    };
    serde_json::to_writer(&mut counter, value).map_err(|_| {
        format!("a root cache value exceeds the {MAX_VALUE_BYTES}-byte serialized limit")
    })?;
    Ok(counter.bytes)
}

impl ClaimRequest {
    pub fn check(&self) -> Result<Duration, String> {
        check_key(&self.key)?;
        bounded("claim TTL", self.claim_ttl_seconds, MAX_CLAIM_TTL)
    }
}

impl PutRequest {
    pub fn check(&self) -> Result<Duration, String> {
        check_key(&self.key)?;
        check_value_size(&self.value)?;
        bounded("TTL", self.ttl_seconds, MAX_TTL)
    }
}

impl ReleaseRequest {
    pub fn check(&self) -> Result<(), String> {
        check_key(&self.key)
    }
}

impl ClaimAnswer {
    pub fn into_claim(self) -> RootCacheClaim {
        match self {
            ClaimAnswer::Claimed {} => RootCacheClaim::Claimed,
            ClaimAnswer::Hit {
                value,
                remaining_seconds,
            } => RootCacheClaim::Hit(RootCacheHit {
                value,
                remaining: Duration::try_from_secs_f64(remaining_seconds)
                    .unwrap_or_default()
                    .max(MIN_TTL),
            }),
            ClaimAnswer::InFlight { wait_seconds } => RootCacheClaim::InFlight {
                wait: Duration::try_from_secs_f64(wait_seconds)
                    .unwrap_or_default()
                    .max(MIN_TTL),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn key_validation_accepts_typical_keys_and_rejects_bad_ones() {
        for key in [
            "a",
            "msg:<abc@example.com>",
            "search:recipient@example.com:2026-12-10",
            &"k".repeat(MAX_KEY_LEN),
            &"é".repeat(MAX_KEY_LEN),
        ] {
            assert_eq!(check_key(key), Ok(()), "{key}");
        }
        for key in ["", "has\0nul", &"k".repeat(MAX_KEY_LEN + 1)] {
            assert!(check_key(key).is_err(), "{key:?}");
        }
    }

    #[test]
    fn claim_and_put_requests_reject_out_of_bounds_ttls_and_values() {
        let claim = ClaimRequest {
            key: "msg:1".to_owned(),
            claim_ttl_seconds: 60.0,
        };
        assert_eq!(claim.check(), Ok(Duration::from_secs(60)));
        for seconds in [0.0, -1.0, f64::NAN, f64::INFINITY, 3601.0] {
            let bad = ClaimRequest {
                key: "msg:1".to_owned(),
                claim_ttl_seconds: seconds,
            };
            assert!(bad.check().is_err(), "claim ttl {seconds}");
        }

        let put = PutRequest {
            key: "msg:1".to_owned(),
            value: json!([]),
            ttl_seconds: 25.0,
        };
        assert_eq!(put.check(), Ok(Duration::from_secs(25)));
        for seconds in [0.0, -5.0, f64::NAN, f64::INFINITY, 86_401.0] {
            let bad = PutRequest {
                key: "msg:1".to_owned(),
                value: json!({}),
                ttl_seconds: seconds,
            };
            assert!(bad.check().is_err(), "put ttl {seconds}");
        }

        let oversized = PutRequest {
            key: "msg:1".to_owned(),
            value: json!("x".repeat(MAX_VALUE_BYTES)),
            ttl_seconds: 25.0,
        };
        assert!(oversized.check().is_err());

        let exact = PutRequest {
            key: "msg:1".to_owned(),
            value: json!("x".repeat(MAX_VALUE_BYTES - 2)),
            ttl_seconds: 25.0,
        };
        assert_eq!(exact.check(), Ok(Duration::from_secs(25)));
    }

    #[test]
    fn claim_answer_floors_zero_or_negative_remaining_times() {
        assert_eq!(
            ClaimAnswer::Claimed {}.into_claim(),
            RootCacheClaim::Claimed
        );
        assert_eq!(
            ClaimAnswer::InFlight { wait_seconds: 0.0 }.into_claim(),
            RootCacheClaim::InFlight { wait: MIN_TTL }
        );
        assert_eq!(
            ClaimAnswer::InFlight { wait_seconds: -2.0 }.into_claim(),
            RootCacheClaim::InFlight { wait: MIN_TTL }
        );
        assert_eq!(
            ClaimAnswer::Hit {
                value: json!([]),
                remaining_seconds: 0.0,
            }
            .into_claim(),
            RootCacheClaim::Hit(RootCacheHit {
                value: json!([]),
                remaining: MIN_TTL,
            })
        );
        assert_eq!(
            ClaimAnswer::Hit {
                value: json!({"count": 3}),
                remaining_seconds: 12.5,
            }
            .into_claim(),
            RootCacheClaim::Hit(RootCacheHit {
                value: json!({"count": 3}),
                remaining: Duration::from_millis(12_500),
            })
        );
    }

    #[test]
    fn wire_types_reject_unknown_fields() {
        assert!(
            serde_json::from_value::<ClaimRequest>(json!({
                "key": "k",
                "claim_ttl_seconds": 10.0,
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<PutRequest>(json!({
                "key": "k",
                "value": {},
                "ttl_seconds": 10.0,
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ReleaseRequest>(json!({
                "key": "k",
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ClaimAnswer>(json!({
                "state": "claimed",
                "extra": true
            }))
            .is_err()
        );
        assert_eq!(
            serde_json::to_value(ClaimAnswer::Claimed {}).expect("serializes"),
            json!({"state": "claimed"})
        );
    }

    #[tokio::test]
    async fn task_context_checks_declaration_and_maps_reader_errors() {
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Arc;

        use ace_results::ObservableKind;
        use uuid::Uuid;

        use crate::context::{Observable, TaskContext};
        use crate::example::LineStats;
        use crate::module::{Module, ModuleError};
        use crate::reads::{ReadError, Reader};

        struct Undeclared;
        impl Module for Undeclared {
            const NAME: &'static str = "test_undeclared_root_cache";
            const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
            type Output = LineStats;
            type Settings = ();
            fn init(_: &()) -> Result<Self, ModuleError> {
                Ok(Undeclared)
            }
        }

        struct Declared;
        impl Module for Declared {
            const NAME: &'static str = "test_declared_root_cache";
            const INPUTS: &'static [ObservableKind] = &[ObservableKind::Fqdn];
            const USES_ROOT_CACHE: bool = true;
            type Output = LineStats;
            type Settings = ();
            fn init(_: &()) -> Result<Self, ModuleError> {
                Ok(Declared)
            }
        }

        struct StubReader(fn(&'static str) -> Result<Value, ReadError>);
        impl Reader for StubReader {
            fn read<'a>(
                &'a self,
                _task: i64,
                read: &'static str,
                _request: Value,
            ) -> Pin<Box<dyn Future<Output = Result<Value, ReadError>> + Send + 'a>> {
                let res = (self.0)(read);
                Box::pin(async move { res })
            }
        }

        let obs = || Observable::new(ObservableKind::Fqdn, "example.com");

        // Undeclared module is refused locally before reaching the reader.
        let ctx = TaskContext::new::<Undeclared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(1)
            .with_reader(Some(Arc::new(StubReader(|_| {
                Ok(json!({"state": "claimed"}))
            }))));
        assert!(matches!(
            ctx.root_cache_claim("k", Duration::from_secs(10)).await,
            Err(ModuleError::Other(_))
        ));
        assert!(matches!(
            ctx.root_cache_put("k", &json!([]), Duration::from_secs(10))
                .await,
            Err(ModuleError::Other(_))
        ));
        assert!(matches!(
            ctx.root_cache_release("k").await,
            Err(ModuleError::Other(_))
        ));

        // Declared module without a lease-API reader is refused locally.
        let no_reader = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()));
        assert!(matches!(
            no_reader
                .root_cache_claim("k", Duration::from_secs(10))
                .await,
            Err(ModuleError::Other(_))
        ));

        // LeaseLost maps to Cancelled, Unavailable maps to Unavailable, Refused maps to Other.
        let lease_lost = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(2)
            .with_reader(Some(Arc::new(StubReader(|_| {
                Err(ReadError::LeaseLost("expired"))
            }))));
        assert!(matches!(
            lease_lost
                .root_cache_claim("k", Duration::from_secs(10))
                .await,
            Err(ModuleError::Cancelled)
        ));
        assert!(matches!(
            lease_lost
                .root_cache_put("k", &json!(1), Duration::from_secs(10))
                .await,
            Err(ModuleError::Cancelled)
        ));
        assert!(matches!(
            lease_lost.root_cache_release("k").await,
            Err(ModuleError::Cancelled)
        ));

        let unavailable = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(3)
            .with_reader(Some(Arc::new(StubReader(|read| {
                Err(ReadError::Unavailable {
                    read,
                    source: "503".into(),
                })
            }))));
        assert!(matches!(
            unavailable
                .root_cache_claim("k", Duration::from_secs(10))
                .await,
            Err(ModuleError::Unavailable(_))
        ));
        assert!(matches!(
            unavailable
                .root_cache_put("k", &json!(1), Duration::from_secs(10))
                .await,
            Err(ModuleError::Unavailable(_))
        ));
        assert!(matches!(
            unavailable.root_cache_release("k").await,
            Err(ModuleError::Unavailable(_))
        ));

        let refused = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(4)
            .with_reader(Some(Arc::new(StubReader(|read| {
                Err(ReadError::Refused {
                    read,
                    status: 400,
                    message: "bad key".into(),
                })
            }))));
        assert!(matches!(
            refused.root_cache_claim("k", Duration::from_secs(10)).await,
            Err(ModuleError::Other(_))
        ));
        assert!(matches!(
            refused
                .root_cache_put("k", &json!(1), Duration::from_secs(10))
                .await,
            Err(ModuleError::Other(_))
        ));
        assert!(matches!(
            refused.root_cache_release("k").await,
            Err(ModuleError::Other(_))
        ));

        // Positive release responses deserialize `released` faithfully; bad payloads fail with Other.
        let release_true = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(5)
            .with_reader(Some(Arc::new(StubReader(|read| {
                assert_eq!(read, RELEASE_READ);
                Ok(json!({"released": true}))
            }))));
        assert!(
            release_true
                .root_cache_release("k")
                .await
                .expect("release true")
        );

        let release_false = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(6)
            .with_reader(Some(Arc::new(StubReader(|read| {
                assert_eq!(read, RELEASE_READ);
                Ok(json!({"released": false}))
            }))));
        assert!(
            !release_false
                .root_cache_release("k")
                .await
                .expect("release false")
        );

        let release_bad_wire = TaskContext::new::<Declared>(Uuid::new_v4(), obs(), Arc::new(()))
            .with_task_id(7)
            .with_reader(Some(Arc::new(StubReader(|_| Ok(json!({"wrong": true}))))));
        assert!(matches!(
            release_bad_wire.root_cache_release("k").await,
            Err(ModuleError::Other(_))
        ));
    }

    #[test]
    #[should_panic(expected = "a parser can't use the root cache")]
    fn parser_manifest_refuses_uses_root_cache() {
        use ace_results::ObservableKind;

        use crate::context::TaskContext;
        use crate::example::LineStats;
        use crate::manifest::Manifest;
        use crate::module::{Module, ModuleError, Outcome, Parser};

        struct BadParser;
        impl Module for BadParser {
            const NAME: &'static str = "test_bad_parser_root_cache";
            const INPUTS: &'static [ObservableKind] = &[ObservableKind::File];
            const USES_ROOT_CACHE: bool = true;
            type Output = LineStats;
            type Settings = ();
            fn init(_: &()) -> Result<Self, ModuleError> {
                Ok(BadParser)
            }
        }
        impl Parser for BadParser {
            fn analyze(&self, _ctx: &TaskContext<()>) -> Result<Outcome<LineStats>, ModuleError> {
                Ok(Outcome::Skipped("nope".to_owned()))
            }
        }
        let _ = Manifest::parser::<BadParser>();
    }
}
