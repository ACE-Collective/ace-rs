//! Short-lived HMAC-SHA256 tokens scoped to a single task (PLAN.md 8.7, 0007 *Containment*).
//!
//! On AWS Lambda, a parser task process shares the execution environment with its handler and can
//! read `/proc/<ppid>/environ` and `/proc/<ppid>/mem` (`docs/measurements/lambda-containment.md`).
//! Giving a parser function a pool-wide API token would let a compromised parser lease or end
//! arbitrary tasks across the pool. Instead, the core mints a short-lived token bound to one task
//! id:
//!
//! - **Dispatch tokens** (`can_claim: true`, `worker: None`) travel with the task's SQS message so
//!   a parser Lambda can claim that task (`POST /api/worker/v1/tasks/{id}/claim`) and report its
//!   lifecycle without holding a pool token.
//! - **Report tokens** (`can_claim: false`, `worker: Some(...)`) are returned on `LeasedTask` once
//!   claimed and authorize only `renew`, `uploads`, `end` and `release` for that exact task id and
//!   worker before `exp`.
//!
//! Both kinds are refused on any other task id (`403 Forbidden`), after expiry (`401 Unauthorized`),
//! and on non-task endpoints such as `POST /api/worker/v1/lease` or task data reads.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Environment variable holding the 32-byte (64-hex-char) signing key shared by all core replicas.
pub const TASK_TOKEN_KEY_VAR: &str = "ACE_RS_TASK_TOKEN_KEY";
/// Environment variable configuring the task token lifetime in seconds (default 900 s).
pub const TASK_TOKEN_TTL_SECONDS_VAR: &str = "ACE_RS_TASK_TOKEN_TTL_SECONDS";

/// Prefix distinguishing per-task tokens from opaque pool or admin bearer tokens.
pub const TASK_TOKEN_PREFIX: &str = "ace_task_v1.";

/// Default lifetime of a newly issued task token (15 minutes, matching `ApiConfig::url_expiry`).
pub const DEFAULT_TASK_TOKEN_TTL: Duration = Duration::from_secs(900);

type HmacSha256 = Hmac<Sha256>;

/// True when `token` carries the per-task token prefix.
pub fn is_task_token(token: &str) -> bool {
    token.starts_with(TASK_TOKEN_PREFIX)
}

/// Signing key for per-task tokens: 32 random bytes, held only by the core.
#[derive(Clone)]
pub struct TaskTokenKey(Arc<[u8; 32]>);

impl std::fmt::Debug for TaskTokenKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TaskTokenKey(id {})", hex::encode(self.id()))
    }
}

impl TaskTokenKey {
    pub fn new(key: [u8; 32]) -> Self {
        TaskTokenKey(Arc::new(key))
    }

    /// Generates a fresh 32-byte key from the OS CSPRNG.
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("OS CSPRNG failed generating task token key");
        TaskTokenKey::new(bytes)
    }

    /// Parses a 32-byte key from 64 hex digits.
    pub fn from_hex(text: &str) -> Result<Self, String> {
        let bytes =
            hex::decode(text.trim()).map_err(|e| format!("the task token key isn't hex: {e}"))?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|b: Vec<u8>| format!("the task token key is {} bytes, not 32", b.len()))?;
        Ok(TaskTokenKey::new(key))
    }

    /// Reads [`TASK_TOKEN_KEY_VAR`] from `env`, returning `Ok(None)` when unset or empty.
    pub fn from_lookup(env: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        match env(TASK_TOKEN_KEY_VAR) {
            Some(raw) if !raw.trim().is_empty() => Self::from_hex(&raw).map(Some),
            _ => Ok(None),
        }
    }

    /// Reads [`TASK_TOKEN_KEY_VAR`] from the process environment.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(&|name| std::env::var(name).ok())
    }

    /// First 8 bytes of SHA-256 of `ace-task-token-key-id:` and the key, for redacted logging.
    pub fn id(&self) -> [u8; 8] {
        let digest = Sha256::new()
            .chain_update(b"ace-task-token-key-id:")
            .chain_update(self.0.as_slice())
            .finalize();
        let mut id = [0u8; 8];
        id.copy_from_slice(&digest[..8]);
        id
    }

    /// Signs `claims` into a `ace_task_v1.<payload>.<mac>` bearer token.
    pub fn issue(&self, claims: &TaskTokenClaims) -> String {
        let json = serde_json::to_vec(claims).expect("TaskTokenClaims always serializes");
        let payload = URL_SAFE_NO_PAD.encode(&json);
        let tag = self.sign(payload.as_bytes());
        format!(
            "{TASK_TOKEN_PREFIX}{payload}.{}",
            URL_SAFE_NO_PAD.encode(tag)
        )
    }

    /// Issues a report-only token pinned to one task id, pool and worker (`can_claim: false`).
    pub fn issue_report(&self, task_id: i64, pool: &str, worker: &str, ttl: Duration) -> String {
        let exp = (Utc::now() + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::MAX))
            .timestamp();
        self.issue(&TaskTokenClaims {
            task_id,
            pool: pool.to_owned(),
            worker: Some(worker.to_owned()),
            can_claim: false,
            exp,
        })
    }

    /// Issues a dispatch token carried in an SQS message (`can_claim: true`, worker chosen on claim).
    pub fn issue_dispatch(&self, task_id: i64, pool: &str, ttl: Duration) -> String {
        let exp = (Utc::now() + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::MAX))
            .timestamp();
        self.issue(&TaskTokenClaims {
            task_id,
            pool: pool.to_owned(),
            worker: None,
            can_claim: true,
            exp,
        })
    }

    /// Verifies `token`'s signature and expiry at `now`, returning its claims.
    pub fn verify(
        &self,
        token: &str,
        now: DateTime<Utc>,
    ) -> Result<TaskTokenClaims, TaskTokenError> {
        let rest = token
            .strip_prefix(TASK_TOKEN_PREFIX)
            .ok_or(TaskTokenError::Malformed)?;
        let (payload, tag_b64) = rest.split_once('.').ok_or(TaskTokenError::Malformed)?;
        if payload.is_empty() || tag_b64.is_empty() || tag_b64.contains('.') {
            return Err(TaskTokenError::Malformed);
        }
        let tag = URL_SAFE_NO_PAD
            .decode(tag_b64)
            .map_err(|_| TaskTokenError::Malformed)?;
        let mut mac =
            HmacSha256::new_from_slice(self.0.as_slice()).expect("HMAC accepts any key length");
        mac.update(TASK_TOKEN_PREFIX.as_bytes());
        mac.update(payload.as_bytes());
        mac.verify_slice(&tag)
            .map_err(|_| TaskTokenError::InvalidSignature)?;

        let json = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| TaskTokenError::Malformed)?;
        let claims: TaskTokenClaims =
            serde_json::from_slice(&json).map_err(|_| TaskTokenError::Malformed)?;
        if now.timestamp() >= claims.exp {
            return Err(TaskTokenError::Expired {
                task_id: claims.task_id,
            });
        }
        Ok(claims)
    }

    fn sign(&self, payload_b64: &[u8]) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(self.0.as_slice()).expect("HMAC accepts any key length");
        mac.update(TASK_TOKEN_PREFIX.as_bytes());
        mac.update(payload_b64);
        mac.finalize().into_bytes().into()
    }
}

/// Claims authenticated by a per-task token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskTokenClaims {
    pub task_id: i64,
    pub pool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<String>,
    #[serde(default)]
    pub can_claim: bool,
    /// Expiry as a Unix timestamp in seconds (UTC). Valid strictly while `now < exp`.
    pub exp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TaskTokenError {
    #[error("malformed task token")]
    Malformed,
    #[error("task token signature is invalid")]
    InvalidSignature,
    #[error("task token for task {task_id} has expired")]
    Expired { task_id: i64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_refusals() {
        let key = TaskTokenKey::new([0x11; 32]);
        let other_key = TaskTokenKey::new([0x22; 32]);
        let now = Utc::now();

        let claims = TaskTokenClaims {
            task_id: 42,
            pool: "parsers".to_owned(),
            worker: Some("lambda-1".to_owned()),
            can_claim: false,
            exp: now.timestamp() + 300,
        };
        let token = key.issue(&claims);
        assert!(is_task_token(&token));
        assert_eq!(key.verify(&token, now).expect("valid"), claims);

        // Wrong signing key is refused.
        assert_eq!(
            other_key.verify(&token, now),
            Err(TaskTokenError::InvalidSignature)
        );

        // Tampered payload is refused.
        let (prefix_payload, sig) = token.rsplit_once('.').expect("dot");
        let tampered = format!("{prefix_payload}A.{sig}");
        assert_eq!(
            key.verify(&tampered, now),
            Err(TaskTokenError::InvalidSignature)
        );

        // Expired at exp and after exp.
        let at_exp = DateTime::from_timestamp(claims.exp, 0).expect("ts");
        assert_eq!(
            key.verify(&token, at_exp),
            Err(TaskTokenError::Expired { task_id: 42 })
        );
        let after_exp = DateTime::from_timestamp(claims.exp + 1, 0).expect("ts");
        assert_eq!(
            key.verify(&token, after_exp),
            Err(TaskTokenError::Expired { task_id: 42 })
        );

        // Malformed inputs.
        assert_eq!(
            key.verify("not-a-task-token", now),
            Err(TaskTokenError::Malformed)
        );
        assert_eq!(
            key.verify("ace_task_v1.onlyonepart", now),
            Err(TaskTokenError::Malformed)
        );
        assert_eq!(
            key.verify("ace_task_v1.a.b.c", now),
            Err(TaskTokenError::Malformed)
        );
    }

    #[test]
    fn from_hex_validates_length_and_hex() {
        let hex_key = "ab".repeat(32);
        let parsed = TaskTokenKey::from_hex(&hex_key).expect("valid hex");
        assert_eq!(parsed.0.as_slice(), &[0xab; 32]);
        assert!(TaskTokenKey::from_hex("abcd").is_err());
        assert!(TaskTokenKey::from_hex(&"zz".repeat(32)).is_err());
        assert!(!format!("{parsed:?}").contains(&hex_key));
    }
}
